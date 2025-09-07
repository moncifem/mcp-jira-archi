# jira_mcp_server.py
import os
import httpx
from typing import Any, Dict, List, Optional
from pydantic import AnyHttpUrl
from fastmcp import FastMCP
from fastmcp.server.auth import RemoteAuthProvider
from fastmcp.server.auth.providers.jwt import JWTVerifier
from fastmcp.server.middleware import Middleware, MiddlewareContext
from fastmcp.exceptions import AuthorizationError, ToolError

# Keycloak configuration
ISSUER = os.getenv("KEYCLOAK_ISSUER", "http://localhost:8080/realms/demo")
JWKS_URI = f"{ISSUER}/protocol/openid-connect/certs"
AUDIENCE = os.getenv("KEYCLOAK_AUDIENCE", "mcp-client")
RESOURCE_SERVER_URL = os.getenv("MCP_SERVER_URL", "http://localhost:8000/mcp")

# Jira configuration
JIRA_BASE_URL = os.getenv("JIRA_BASE_URL", "https://your-company.atlassian.net")
JIRA_API_URL = f"{JIRA_BASE_URL}/rest/api/3"

# Create JWT verifier for Keycloak tokens
token_verifier = JWTVerifier(
    issuer=ISSUER,
    jwks_uri=JWKS_URI,
    audience=AUDIENCE,
    leeway=30,
)

# Create auth provider with both MCP and Jira scopes
auth = RemoteAuthProvider(
    token_verifier=token_verifier,
    authorization_servers=[AnyHttpUrl(ISSUER)],
    resource_server_url=RESOURCE_SERVER_URL,
    # Support both MCP access and Jira delegation
    scopes_supported=["mcp", "jira", "openid", "profile"],
)

# Initialize FastMCP server
mcp = FastMCP("Jira MCP Server with Keycloak Auth", auth=auth)

class JiraAuthMiddleware(Middleware):
    """Middleware to validate required scopes and extract bearer token for Jira calls"""
    
    async def on_call_tool(self, context: MiddlewareContext, call_next):
        # Check if this is a Jira-related tool
        tool_name = getattr(context, 'tool_name', '')
        if tool_name.startswith('jira_'):
            # Validate scopes
            if context.fastmcp_context and hasattr(context.fastmcp_context, 'user'):
                claims = context.fastmcp_context.user.get('claims', {})
                scopes = claims.get('scope', '').split()
                
                # Check for both MCP and Jira scopes
                if 'mcp' not in scopes:
                    raise AuthorizationError("Missing required 'mcp' scope for MCP access")
                if 'jira' not in scopes:
                    raise AuthorizationError("Missing required 'jira' scope for Jira access")
                
                # Store the raw bearer token for Jira API calls
                # The token is available in the original request headers
                bearer_token = getattr(context, 'bearer_token', None)
                if not bearer_token:
                    raise AuthorizationError("Bearer token not available for Jira delegation")
                
                # Add token to context for tools to use
                context.jira_token = bearer_token
        
        return await call_next(context)

# Add the middleware
mcp.add_middleware(JiraAuthMiddleware())

class JiraClient:
    """Helper class to make authenticated Jira API calls using the user's token"""
    
    def __init__(self, bearer_token: str):
        self.bearer_token = bearer_token
        self.headers = {
            "Authorization": f"Bearer {bearer_token}",
            "Accept": "application/json",
            "Content-Type": "application/json"
        }
    
    async def get_issue(self, issue_key: str) -> Dict[str, Any]:
        """Get a Jira issue by key"""
        async with httpx.AsyncClient() as client:
            response = await client.get(
                f"{JIRA_API_URL}/issue/{issue_key}",
                headers=self.headers
            )
            if response.status_code == 401:
                raise ToolError(f"Jira authentication failed. Token may not have Jira access.")
            elif response.status_code == 403:
                raise ToolError(f"Insufficient permissions to access issue {issue_key}")
            elif response.status_code == 404:
                raise ToolError(f"Issue {issue_key} not found")
            
            response.raise_for_status()
            return response.json()
    
    async def search_issues(self, jql: str, max_results: int = 50) -> Dict[str, Any]:
        """Search Jira issues using JQL"""
        async with httpx.AsyncClient() as client:
            params = {
                "jql": jql,
                "maxResults": max_results,
                "fields": "key,summary,status,assignee,priority,created,updated"
            }
            response = await client.get(
                f"{JIRA_API_URL}/search",
                headers=self.headers,
                params=params
            )
            if response.status_code == 401:
                raise ToolError("Jira authentication failed. Token may not have Jira access.")
            elif response.status_code == 400:
                raise ToolError(f"Invalid JQL query: {jql}")
            
            response.raise_for_status()
            return response.json()
    
    async def create_issue(self, project_key: str, summary: str, description: str, 
                          issue_type: str = "Task") -> Dict[str, Any]:
        """Create a new Jira issue"""
        issue_data = {
            "fields": {
                "project": {"key": project_key},
                "summary": summary,
                "description": {
                    "type": "doc",
                    "version": 1,
                    "content": [
                        {
                            "type": "paragraph",
                            "content": [{"type": "text", "text": description}]
                        }
                    ]
                },
                "issuetype": {"name": issue_type}
            }
        }
        
        async with httpx.AsyncClient() as client:
            response = await client.post(
                f"{JIRA_API_URL}/issue",
                headers=self.headers,
                json=issue_data
            )
            if response.status_code == 401:
                raise ToolError("Jira authentication failed. Token may not have Jira access.")
            elif response.status_code == 403:
                raise ToolError(f"Insufficient permissions to create issues in project {project_key}")
            
            response.raise_for_status()
            return response.json()

# Helper function to get Jira client from context
def get_jira_client(context: MiddlewareContext) -> JiraClient:
    """Extract bearer token from context and create Jira client"""
    if not hasattr(context, 'jira_token'):
        raise ToolError("Jira token not available. Ensure proper authentication.")
    return JiraClient(context.jira_token)

@mcp.tool
async def jira_get_issue(issue_key: str) -> str:
    """
    Get details of a Jira issue by its key (e.g., PROJ-123).
    
    Args:
        issue_key: The Jira issue key (e.g., "PROJ-123")
    
    Returns:
        JSON string with issue details
    """
    # Access the current context (this requires FastMCP's context access)
    from fastmcp.server.context import get_current_context
    context = get_current_context()
    
    jira_client = get_jira_client(context)
    issue = await jira_client.get_issue(issue_key)
    
    # Format the response
    fields = issue.get('fields', {})
    return f"""Issue: {issue['key']}
Summary: {fields.get('summary', 'N/A')}
Status: {fields.get('status', {}).get('name', 'N/A')}
Assignee: {fields.get('assignee', {}).get('displayName', 'Unassigned') if fields.get('assignee') else 'Unassigned'}
Priority: {fields.get('priority', {}).get('name', 'N/A')}
Created: {fields.get('created', 'N/A')}
Updated: {fields.get('updated', 'N/A')}

Description: {fields.get('description', {}).get('content', [{}])[0].get('content', [{}])[0].get('text', 'No description') if fields.get('description') else 'No description'}
"""

@mcp.tool
async def jira_search_issues(jql: str, max_results: int = 20) -> str:
    """
    Search Jira issues using JQL (Jira Query Language).
    
    Args:
        jql: JQL query string (e.g., "project = MYPROJ AND status = Open")
        max_results: Maximum number of results to return (default: 20)
    
    Returns:
        Formatted list of matching issues
    """
    from fastmcp.server.context import get_current_context
    context = get_current_context()
    
    jira_client = get_jira_client(context)
    result = await jira_client.search_issues(jql, max_results)
    
    issues = result.get('issues', [])
    total = result.get('total', 0)
    
    if not issues:
        return f"No issues found for query: {jql}"
    
    response = f"Found {len(issues)} of {total} issues:\n\n"
    for issue in issues:
        fields = issue.get('fields', {})
        response += f"• {issue['key']}: {fields.get('summary', 'No summary')}\n"
        response += f"  Status: {fields.get('status', {}).get('name', 'N/A')} | "
        response += f"Priority: {fields.get('priority', {}).get('name', 'N/A')}\n\n"
    
    return response

@mcp.tool
async def jira_create_issue(project_key: str, summary: str, description: str, 
                          issue_type: str = "Task") -> str:
    """
    Create a new Jira issue.
    
    Args:
        project_key: The Jira project key (e.g., "MYPROJ")
        summary: Issue summary/title
        description: Issue description
        issue_type: Type of issue (default: "Task")
    
    Returns:
        Details of the created issue
    """
    from fastmcp.server.context import get_current_context
    context = get_current_context()
    
    jira_client = get_jira_client(context)
    result = await jira_client.create_issue(project_key, summary, description, issue_type)
    
    return f"""Successfully created issue:
Key: {result['key']}
ID: {result['id']}
URL: {JIRA_BASE_URL}/browse/{result['key']}
"""

@mcp.tool
def mcp_status() -> str:
    """Get the status of the MCP server and authentication info."""
    return "MCP Server is running with Keycloak authentication and Jira integration enabled."

if __name__ == "__main__":
    # Run the server
    mcp.run(transport="http", host="0.0.0.0", port=8000)
