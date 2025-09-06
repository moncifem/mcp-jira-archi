# mcp-jira-archi

# Token-Based Keycloak-Jira MCP Server (No Database)

## Ultra-Simplified Architecture (Token-Based Only)

```mermaid
graph TB
    subgraph "Client Layer"
        A1[VS Code Extension]
        A2[Web Application]
        A3[CLI Tool]
        A4[Claude MCP Client]
    end
    
    subgraph "MCP Server (Stateless)"
        B1[HTTP Streaming Server]
        B2[JWT Token Decoder]
        B3[Permission Checker]
    end
    
    subgraph "External Systems"
        C1[Keycloak IdP]
        C2[Jira API]
    end
    
    A1 -->|Username/Password -> Token| B1
    A2 -->|Bearer Token| B1
    A3 -->|Bearer Token| B1
    A4 -->|Token/Credentials| B1
    
    B1 --> B2
    B2 --> B3
    B1 -->|Token Auth| C2
    
    B2 -.->|Validate Token| C1
    A1 -.->|Get Token| C1
    
    classDef client fill:#e1f5fe
    classDef server fill:#e8f5e8
    classDef external fill:#fff3e0
    
    class A1,A2,A3,A4 client
    class B1,B2,B3 server
    class C1,C2 external
```

## JWT Token Structure Example

```json
{
  "sub": "12345-67890-abcdef",
  "preferred_username": "john.doe",
  "email": "john.doe@company.com",
  "realm_access": {
    "roles": ["jira-user", "developer"]
  },
  "resource_access": {
    "jira-mcp-client": {
      "roles": ["jira-read", "jira-write"]
    }
  },
  "custom_permissions": [
    "jira_issues:read",
    "jira_issues:write", 
    "jira_projects:read"
  ],
  "groups": ["/developers", "/jira-users"],
  "exp": 1703764800,
  "iat": 1703761200
}
```

## Python Implementation (Database-Free)

### Minimal Dependencies

```python
# requirements.txt
fastapi==0.104.1
uvicorn==0.24.0
httpx==0.25.2
python-keycloak==3.7.0
pydantic==2.5.0
python-jose[cryptography]==3.3.0
structlog==23.2.0
```

### Complete MCP Server (No Database)

```python
# server.py
from fastapi import FastAPI, HTTPException, Depends, Request, Header
from fastapi.responses import StreamingResponse
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from keycloak import KeycloakOpenID
from jose import jwt, JWTError
import httpx
import json
import asyncio
import structlog
from typing import AsyncGenerator, Optional, Annotated, List
from pydantic import BaseModel
import os
from datetime import datetime

# Setup logging
logger = structlog.get_logger()

# Configuration
KEYCLOAK_SERVER_URL = os.getenv("KEYCLOAK_SERVER_URL", "https://your-keycloak.com")
KEYCLOAK_REALM = os.getenv("KEYCLOAK_REALM", "your-realm")
KEYCLOAK_CLIENT_ID = os.getenv("KEYCLOAK_CLIENT_ID", "jira-mcp-client")
KEYCLOAK_CLIENT_SECRET = os.getenv("KEYCLOAK_CLIENT_SECRET", "")
JIRA_BASE_URL = os.getenv("JIRA_BASE_URL", "https://your-company.atlassian.net")

# FastAPI app
app = FastAPI(title="Token-Based Keycloak-Jira MCP Server", version="1.0.0")
security = HTTPBearer(auto_error=False)

# Keycloak setup
keycloak_openid = KeycloakOpenID(
    server_url=KEYCLOAK_SERVER_URL,
    client_id=KEYCLOAK_CLIENT_ID,
    realm_name=KEYCLOAK_REALM,
    client_secret_key=KEYCLOAK_CLIENT_SECRET
)

try:
    public_key = "-----BEGIN PUBLIC KEY-----\n" + \
                 keycloak_openid.public_key() + \
                 "\n-----END PUBLIC KEY-----"
    logger.info("Successfully connected to Keycloak")
except Exception as e:
    logger.error("Failed to get Keycloak public key", error=str(e))
    public_key = None

# Request Models
class AuthRequest(BaseModel):
    username: str
    password: str

class JiraIssuesRequest(BaseModel):
    project: Optional[str] = None
    status: Optional[str] = None
    assignee: Optional[str] = None
    limit: int = 20

# Auth Context from JWT Token
class AuthContext:
    def __init__(self, token_data: dict, access_token: str):
        self.user_id = token_data.get('sub')
        self.username = token_data.get('preferred_username', '')
        self.email = token_data.get('email', '')
        self.access_token = access_token
        self.token_data = token_data
        
        # Extract roles and permissions from token
        self.realm_roles = token_data.get('realm_access', {}).get('roles', [])
        self.client_roles = token_data.get('resource_access', {}).get(KEYCLOAK_CLIENT_ID, {}).get('roles', [])
        self.groups = token_data.get('groups', [])
        self.custom_permissions = token_data.get('custom_permissions', [])
        
        # Build comprehensive permissions list
        self.permissions = self._extract_permissions()
    
    def _extract_permissions(self) -> List[str]:
        """Extract permissions from various token fields"""
        permissions = set()
        
        # Direct permissions from token
        permissions.update(self.custom_permissions)
        
        # Map Keycloak roles to permissions
        role_permission_map = {
            'jira-admin': [
                'jira_issues:read', 'jira_issues:write', 'jira_issues:delete',
                'jira_projects:read', 'jira_projects:write', 'jira_admin:full'
            ],
            'jira-user': [
                'jira_issues:read', 'jira_issues:write', 'jira_projects:read'
            ],
            'jira-reader': [
                'jira_issues:read', 'jira_projects:read'
            ],
            'jira-write': [
                'jira_issues:write'
            ],
            'jira-read': [
                'jira_issues:read', 'jira_projects:read'
            ]
        }
        
        # Add permissions based on realm roles
        for role in self.realm_roles:
            if role in role_permission_map:
                permissions.update(role_permission_map[role])
        
        # Add permissions based on client roles
        for role in self.client_roles:
            if role in role_permission_map:
                permissions.update(role_permission_map[role])
        
        # Add permissions based on groups
        group_permission_map = {
            '/jira-admins': ['jira_admin:full'],
            '/developers': ['jira_issues:read', 'jira_issues:write'],
            '/support': ['jira_issues:read'],
        }
        
        for group in self.groups:
            if group in group_permission_map:
                permissions.update(group_permission_map[group])
        
        return list(permissions)
    
    def has_permission(self, permission: str) -> bool:
        """Check if user has specific permission"""
        return permission in self.permissions
    
    def has_role(self, role: str) -> bool:
        """Check if user has specific role"""
        return role in self.realm_roles or role in self.client_roles
    
    def is_admin(self) -> bool:
        """Check if user is admin"""
        return self.has_role('jira-admin') or self.has_permission('jira_admin:full')
    
    def to_dict(self) -> dict:
        """Convert to dictionary for API responses"""
        return {
            "user_id": self.user_id,
            "username": self.username,
            "email": self.email,
            "realm_roles": self.realm_roles,
            "client_roles": self.client_roles,
            "groups": self.groups,
            "permissions": self.permissions,
            "is_admin": self.is_admin()
        }

# Authentication functions
async def validate_token(token: str) -> dict:
    """Validate JWT token with Keycloak"""
    if not public_key:
        raise ValueError("Keycloak public key not available")
    
    try:
        # Decode and validate JWT
        decoded_token = jwt.decode(
            token,
            public_key,
            algorithms=["RS256"],
            audience=KEYCLOAK_CLIENT_ID,
            options={"verify_exp": True}
        )
        
        logger.info("Token validated successfully", user=decoded_token.get('preferred_username'))
        return decoded_token
        
    except JWTError as e:
        logger.warning("Token validation failed", error=str(e))
        raise ValueError(f"Invalid token: {str(e)}")

async def authenticate_credentials(username: str, password: str) -> dict:
    """Authenticate with username/password and return token data"""
    try:
        logger.info("Authenticating user with credentials", username=username)
        
        token_response = keycloak_openid.token(username, password)
        access_token = token_response['access_token']
        
        # Validate the token to get user info with roles
        decoded_token = await validate_token(access_token)
        decoded_token['access_token'] = access_token
        
        logger.info("Credential authentication successful", username=username)
        return decoded_token
        
    except Exception as e:
        logger.error("Credential authentication failed", username=username, error=str(e))
        raise ValueError(f"Authentication failed: {str(e)}")

# Authentication dependency
async def get_auth_context(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security),
    authorization: Annotated[Optional[str], Header()] = None
) -> AuthContext:
    """Extract and validate authentication from request"""
    
    # Try bearer token first
    token = None
    if credentials and credentials.scheme.lower() == "bearer":
        token = credentials.credentials
    elif authorization and authorization.startswith("Bearer "):
        token = authorization[7:]
    
    if token:
        try:
            token_data = await validate_token(token)
            return AuthContext(token_data, token)
        except ValueError as e:
            logger.warning("Token validation failed, trying credentials", error=str(e))
    
    # Try credentials from request body for initial authentication
    if request.method == "POST":
        try:
            body = await request.json()
            if "username" in body and "password" in body:
                token_data = await authenticate_credentials(body["username"], body["password"])
                access_token = token_data.pop('access_token')
                return AuthContext(token_data, access_token)
        except (json.JSONDecodeError, KeyError, ValueError) as e:
            logger.warning("Credential authentication failed", error=str(e))
    
    raise HTTPException(status_code=401, detail="Authentication required")

def require_permission(permission: str):
    """Dependency to check specific permission"""
    def check_permission(auth_context: AuthContext = Depends(get_auth_context)):
        if not auth_context.has_permission(permission):
            logger.warning(
                "Permission denied", 
                user=auth_context.username, 
                required_permission=permission,
                user_permissions=auth_context.permissions
            )
            raise HTTPException(
                status_code=403, 
                detail=f"Permission '{permission}' required. Available permissions: {', '.join(auth_context.permissions)}"
            )
        return auth_context
    return check_permission

def require_role(role: str):
    """Dependency to check specific role"""
    def check_role(auth_context: AuthContext = Depends(get_auth_context)):
        if not auth_context.has_role(role):
            raise HTTPException(
                status_code=403, 
                detail=f"Role '{role}' required"
            )
        return auth_context
    return check_role

# API Endpoints
@app.post("/authenticate")
async def authenticate(auth_req: AuthRequest):
    """Authenticate user and return token + context info"""
    try:
        token_data = await authenticate_credentials(auth_req.username, auth_req.password)
        access_token = token_data.pop('access_token')
        
        auth_context = AuthContext(token_data, access_token)
        
        return {
            "status": "authenticated",
            "access_token": access_token,
            "user": auth_context.to_dict(),
            "expires_at": datetime.fromtimestamp(token_data.get('exp', 0)).isoformat(),
            "issued_at": datetime.fromtimestamp(token_data.get('iat', 0)).isoformat()
        }
    except ValueError as e:
        raise HTTPException(status_code=401, detail=str(e))

@app.get("/me")
async def get_current_user(auth_context: AuthContext = Depends(get_auth_context)):
    """Get current user info from token"""
    return {
        "user": auth_context.to_dict(),
        "token_info": {
            "expires_at": datetime.fromtimestamp(auth_context.token_data.get('exp', 0)).isoformat(),
            "issued_at": datetime.fromtimestamp(auth_context.token_data.get('iat', 0)).isoformat(),
            "issuer": auth_context.token_data.get('iss'),
            "audience": auth_context.token_data.get('aud')
        }
    }

@app.post("/jira/issues/stream")
async def stream_jira_issues(
    request_data: JiraIssuesRequest,
    auth_context: AuthContext = Depends(require_permission("jira_issues:read"))
):
    """Stream Jira issues with real-time updates"""
    
    async def generate_issues():
        try:
            # Build JQL query
            jql_conditions = []
            if request_data.project:
                jql_conditions.append(f'project = "{request_data.project}"')
            if request_data.status:
                jql_conditions.append(f'status = "{request_data.status}"')
            if request_data.assignee:
                if request_data.assignee.lower() == 'currentuser':
                    jql_conditions.append('assignee = currentUser()')
                else:
                    jql_conditions.append(f'assignee = "{request_data.assignee}"')
            
            jql = ' AND '.join(jql_conditions) if jql_conditions else 'project is not EMPTY'
            jql += ' ORDER BY updated DESC'
            
            logger.info(
                "Fetching Jira issues", 
                user=auth_context.username, 
                jql=jql,
                permissions=auth_context.permissions
            )
            
            # Stream initial metadata
            yield f"data: {json.dumps({
                'type': 'metadata', 
                'user': auth_context.username,
                'query': jql,
                'timestamp': datetime.utcnow().isoformat()
            })}\n\n"
            
            async with httpx.AsyncClient(timeout=30.0) as client:
                response = await client.get(
                    f"{JIRA_BASE_URL}/rest/api/3/search",
                    headers={
                        'Authorization': f'Bearer {auth_context.access_token}',
                        'Accept': 'application/json',
                    },
                    params={
                        'jql': jql,
                        'maxResults': request_data.limit,
                        'fields': 'key,summary,status,assignee,priority,created,updated,description,project',
                    }
                )
                
                if response.status_code != 200:
                    error_msg = f"Jira API error: {response.status_code}"
                    logger.error(error_msg, response=response.text[:500])
                    yield f"data: {json.dumps({'type': 'error', 'message': error_msg})}\n\n"
                    return
                
                data = response.json()
                issues = data.get('issues', [])
                
                # Stream total count
                yield f"data: {json.dumps({'type': 'count', 'total': len(issues)})}\n\n"
                
                # Stream issues one by one
                for i, issue in enumerate(issues):
                    try:
                        issue_data = {
                            'type': 'issue',
                            'index': i + 1,
                            'data': {
                                'key': issue['key'],
                                'summary': issue['fields']['summary'],
                                'status': issue['fields']['status']['name'],
                                'assignee': issue['fields']['assignee']['displayName'] if issue['fields']['assignee'] else 'Unassigned',
                                'priority': issue['fields']['priority']['name'] if issue['fields']['priority'] else 'None',
                                'project': issue['fields']['project']['key'],
                                'created': issue['fields']['created'],
                                'updated': issue['fields']['updated'],
                            }
                        }
                        
                        # Add description if available
                        if issue['fields']['description']:
                            try:
                                description = issue['fields']['description']['content'][0]['content'][0]['text']
                                issue_data['data']['description'] = description[:200] + "..." if len(description) > 200 else description
                            except (KeyError, IndexError, TypeError):
                                issue_data['data']['description'] = 'No description'
                        else:
                            issue_data['data']['description'] = 'No description'
                        
                        yield f"data: {json.dumps(issue_data)}\n\n"
                        await asyncio.sleep(0.05)  # Small delay for streaming effect
                        
                    except Exception as issue_error:
                        logger.warning(f"Error processing issue {i}", error=str(issue_error))
                        continue
                
                # Stream completion
                yield f"data: {json.dumps({
                    'type': 'complete', 
                    'message': f'Successfully streamed {len(issues)} issues',
                    'timestamp': datetime.utcnow().isoformat()
                })}\n\n"
                
        except Exception as e:
            logger.error("Error streaming issues", error=str(e))
            yield f"data: {json.dumps({
                'type': 'error', 
                'message': str(e),
                'timestamp': datetime.utcnow().isoformat()
            })}\n\n"
    
    return StreamingResponse(
        generate_issues(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "Access-Control-Allow-Origin": "*",
        }
    )

@app.get("/jira/issue/{issue_key}/stream")
async def stream_issue_details(
    issue_key: str,
    auth_context: AuthContext = Depends(require_permission("jira_issues:read"))
):
    """Stream detailed issue information"""
    
    async def generate_issue_details():
        try:
            logger.info(
                "Fetching issue details", 
                user=auth_context.username, 
                issue=issue_key
            )
            
            async with httpx.AsyncClient(timeout=30.0) as client:
                response = await client.get(
                    f"{JIRA_BASE_URL}/rest/api/3/issue/{issue_key}",
                    headers={
                        'Authorization': f'Bearer {auth_context.access_token}',
                        'Accept': 'application/json',
                    },
                    params={
                        'expand': 'comments,attachments,worklog,transitions',
                    }
                )
                
                if response.status_code == 404:
                    yield f"data: {json.dumps({
                        'type': 'error', 
                        'message': f'Issue {issue_key} not found'
                    })}\n\n"
                    return
                elif response.status_code == 403:
                    yield f"data: {json.dumps({
                        'type': 'error', 
                        'message': f'Access denied to issue {issue_key}'
                    })}\n\n"
                    return
                elif response.status_code != 200:
                    yield f"data: {json.dumps({
                        'type': 'error', 
                        'message': f'Jira API error: {response.status_code}'
                    })}\n\n"
                    return
                
                issue = response.json()
                fields = issue['fields']
                
                # Stream basic info first
                basic_info = {
                    'type': 'basic_info',
                    'data': {
                        'key': issue['key'],
                        'summary': fields['summary'],
                        'status': fields['status']['name'],
                        'assignee': fields['assignee']['displayName'] if fields['assignee'] else 'Unassigned',
                        'reporter': fields['reporter']['displayName'] if fields['reporter'] else 'Unknown',
                        'priority': fields['priority']['name'] if fields['priority'] else 'None',
                        'created': fields['created'],
                        'updated': fields['updated'],
                        'project': {
                            'key': fields['project']['key'],
                            'name': fields['project']['name']
                        } if fields.get('project') else None
                    }
                }
                yield f"data: {json.dumps(basic_info)}\n\n"
                await asyncio.sleep(0.1)
                
                # Stream description
                description_text = 'No description'
                if fields['description']:
                    try:
                        description_text = fields['description']['content'][0]['content'][0]['text']
                    except (KeyError, IndexError, TypeError):
                        description_text = 'Description format not supported'
                
                yield f"data: {json.dumps({
                    'type': 'description',
                    'data': description_text
                })}\n\n"
                await asyncio.sleep(0.1)
                
                # Stream comments if available and user has permission
                if (issue.get('comments') and 
                    issue['comments'].get('comments') and 
                    auth_context.has_permission('jira_issues:read')):
                    
                    comments_data = {
                        'type': 'comments',
                        'data': []
                    }
                    
                    for comment in issue['comments']['comments'][-5:]:  # Last 5 comments
                        try:
                            comment_text = comment['body']['content'][0]['content'][0]['text']
                        except (KeyError, IndexError, TypeError):
                            comment_text = 'Comment format not supported'
                        
                        comments_data['data'].append({
                            'author': comment['author']['displayName'],
                            'created': comment['created'],
                            'body': comment_text[:500] + "..." if len(comment_text) > 500 else comment_text
                        })
                    
                    yield f"data: {json.dumps(comments_data)}\n\n"
                    await asyncio.sleep(0.1)
                
                # Stream available transitions if user can write
                if auth_context.has_permission('jira_issues:write'):
                    transitions = issue.get('transitions', [])
                    if transitions:
                        transitions_data = {
                            'type': 'transitions',
                            'data': [
                                {
                                    'id': t['id'],
                                    'name': t['name'],
                                    'to_status': t['to']['name']
                                } for t in transitions
                            ]
                        }
                        yield f"data: {json.dumps(transitions_data)}\n\n"
                
                # Stream completion
                yield f"data: {json.dumps({
                    'type': 'complete',
                    'timestamp': datetime.utcnow().isoformat()
                })}\n\n"
                
        except Exception as e:
            logger.error("Error streaming issue details", error=str(e))
            yield f"data: {json.dumps({
                'type': 'error', 
                'message': str(e),
                'timestamp': datetime.utcnow().isoformat()
            })}\n\n"
    
    return StreamingResponse(
        generate_issue_details(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "Access-Control-Allow-Origin": "*",
        }
    )

@app.post("/jira/issue")
async def create_jira_issue(
    issue_data: dict,
    auth_context: AuthContext = Depends(require_permission("jira_issues:write"))
):
    """Create a new Jira issue"""
    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            response = await client.post(
                f"{JIRA_BASE_URL}/rest/api/3/issue",
                headers={
                    'Authorization': f'Bearer {auth_context.access_token}',
                    'Content-Type': 'application/json',
                },
                json=issue_data
            )
            
            if response.status_code == 201:
                result = response.json()
                logger.info(
                    "Issue created successfully", 
                    user=auth_context.username, 
                    issue_key=result.get('key')
                )
                return {
                    "status": "created",
                    "issue": result
                }
            else:
                raise HTTPException(
                    status_code=response.status_code,
                    detail=f"Failed to create issue: {response.text}"
                )
                
    except Exception as e:
        logger.error("Error creating issue", error=str(e))
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/health")
async def health_check():
    return {
        "status": "healthy", 
        "service": "token-based-keycloak-jira-mcp-server",
        "keycloak_connected": public_key is not None,
        "version": "1.0.0",
        "timestamp": datetime.utcnow().isoformat()
    }

@app.get("/debug/token")
async def debug_token(auth_context: AuthContext = Depends(get_auth_context)):
    """Debug endpoint to see token contents (remove in production)"""
    return {
        "token_data": auth_context.token_data,
        "extracted_info": auth_context.to_dict()
    }

if __name__ == "__main__":
    import uvicorn
    
    logger.info("Starting Token-Based Keycloak-Jira MCP Server")
    
    # Run server
    uvicorn.run(
        app, 
        host="0.0.0.0", 
        port=int(os.getenv("PORT", 8000)),
        log_level="info"
    )
```

### Keycloak Token Mapper Configuration

```json
// Custom Token Mapper Configuration for Keycloak Client
{
  "name": "jira-permissions-mapper",
  "protocol": "openid-connect",
  "protocolMapper": "oidc-usermodel-attribute-mapper",
  "config": {
    "user.attribute": "jira_permissions",
    "claim.name": "custom_permissions",
    "jsonType.label": "JSON",
    "id.token.claim": "true",
    "access.token.claim": "true",
    "userinfo.token.claim": "true",
    "multivalued": "true"
  }
}
```

### Environment Configuration

```bash
# .env
KEYCLOAK_SERVER_URL=https://your-keycloak.com
KEYCLOAK_REALM=your-realm
KEYCLOAK_CLIENT_ID=jira-mcp-client
KEYCLOAK_CLIENT_SECRET=your-secret-if-needed
JIRA_BASE_URL=https://your-company.atlassian.net
PORT=8000
LOG_LEVEL=INFO
```

### Client Usage Examples

```python
# Example 1: Using with Bearer Token (Web/Production)
import httpx

async def get_issues_with_token():
    headers = {
        "Authorization": "Bearer eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9...",
        "Content-Type": "application/json"
    }
    
    async with httpx.AsyncClient() as client:
        async with client.stream(
            "POST",
            "http://localhost:8000/jira/issues/stream",
            headers=headers,
            json={"project": "PROJ", "limit": 10}
        ) as response:
            async for line in response.aiter_lines():
                if line.startswith("data: "):
                    data = json.loads(line[6:])
                    print(f"Received: {data}")

# Example 2: Using with Credentials (VSCode/Development)
async def get_issues_with_credentials():
    request_data = {
        "username": "john.doe",
        "password": "password123",
        "project": "PROJ",
        "limit": 10
    }
    
    async with httpx.AsyncClient() as client:
        async with client.stream(
            "POST",
            "http://localhost:8000/jira/issues/stream",
            json=request_data
        ) as response:
            async for line in response.aiter_lines():
                if line.startswith("data: "):
                    data = json.loads(line[6:])
                    print(f"Received: {data}")
```

### Docker Setup

```dockerfile
# Dockerfile
FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install -r requirements.txt

COPY server.py .

EXPOSE 8000

CMD ["python", "server.py"]
```
