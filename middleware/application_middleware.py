"""
Auto-generated middleware file
Contains middleware functions and groups defined in the collection
"""
import os
from fastapi import Request, HTTPException, status
from starlette.middleware.base import BaseHTTPMiddleware
from typing import Callable, List, Dict, Any
import jwt
from clerk_backend_api import Clerk
from clerk_backend_api.security.types import AuthenticateRequestOptions
import httpx
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware



# Middleware: IP Filter Middleware
# Slug: ip-filter-middleware
async def ip-filter-middleware_middleware(request: Request) -> Dict[str, Any]:
    """
    IP Filter Middleware
    Generated from middleware ID: mid_03abfd5d33094d5382367a3807d4a254
    """
    try:
        from fastapi import FastAPI, Request, Response
        import os
        import socket
        import ipaddress
        from typing import List, Optional, Set
        
        def setup_ip_filter_middleware(app: FastAPI) -> FastAPI:
            """
            Setup IP Filter middleware with configurable IP whitelisting and blacklisting
            Supports both IP addresses and domain names (which are resolved to IPs)
            """
            
            # Get configuration from environment variables
            # Allowed IPs/domains (comma-separated list)
            allowed_ips_str = os.getenv("IP_FILTER_ALLOWED_IPS", "")
            allowed_ips_list = [ip.strip() for ip in allowed_ips_str.split(",") if ip.strip()] if allowed_ips_str else []
            
            # Disallowed IPs/domains (comma-separated list)
            disallowed_ips_str = os.getenv("IP_FILTER_DISALLOWED_IPS", "")
            disallowed_ips_list = [ip.strip() for ip in disallowed_ips_str.split(",") if ip.strip()] if disallowed_ips_str else []
            
            # Whether to enable the filter
            enable_filter = os.getenv("IP_FILTER_ENABLED", "false").lower() == "true"
            
            # Whether to use whitelist mode (if true, only allowed IPs can access)
            # If false, only disallowed IPs are blocked
            whitelist_mode = os.getenv("IP_FILTER_WHITELIST_MODE", "false").lower() == "true"
            
            # Cache for resolved domain names to avoid repeated DNS lookups
            domain_to_ip_cache: dict[str, Set[str]] = {}
            
            def resolve_domain_to_ips(domain: str) -> Set[str]:
                """
                Resolve a domain name to a set of IP addresses
                Returns empty set if resolution fails
                """
                if domain in domain_to_ip_cache:
                    return domain_to_ip_cache[domain]
                
                try:
                    # Try to resolve domain to IP addresses
                    ip_addresses = set()
                    # Get all IP addresses (IPv4 and IPv6)
                    addr_info = socket.getaddrinfo(domain, None)
                    for addr in addr_info:
                        ip = addr[4][0]
                        ip_addresses.add(ip)
                    domain_to_ip_cache[domain] = ip_addresses
                    return ip_addresses
                except (socket.gaierror, socket.herror, OSError):
                    # Domain resolution failed
                    domain_to_ip_cache[domain] = set()
                    return set()
            
            def is_valid_ip(ip_str: str) -> bool:
                """Check if a string is a valid IP address"""
                try:
                    ipaddress.ip_address(ip_str)
                    return True
                except ValueError:
                    return False
            
            def normalize_ip_list(ip_list: List[str]) -> Set[str]:
                """
                Normalize a list of IPs/domains to a set of IP addresses
                Resolves domain names to IP addresses
                """
                normalized_ips = set()
                
                for item in ip_list:
                    item = item.strip()
                    if not item:
                        continue
                    
                    # If it's already a valid IP, add it directly
                    if is_valid_ip(item):
                        normalized_ips.add(item)
                    else:
                        # Assume it's a domain name and resolve it
                        resolved_ips = resolve_domain_to_ips(item)
                        normalized_ips.update(resolved_ips)
                
                return normalized_ips
            
            # Normalize allowed and disallowed lists to sets of IP addresses
            allowed_ips_set = normalize_ip_list(allowed_ips_list) if allowed_ips_list else set()
            disallowed_ips_set = normalize_ip_list(disallowed_ips_list) if disallowed_ips_list else set()
            
            def get_client_ip(request: Request) -> Optional[str]:
                """
                Extract the client IP address from the request
                Checks X-Forwarded-For, X-Real-IP headers, and direct client host
                """
                # Check X-Forwarded-For header (for requests behind proxies)
                forwarded_for = request.headers.get("X-Forwarded-For")
                if forwarded_for:
                    # X-Forwarded-For can contain multiple IPs, take the first one
                    client_ip = forwarded_for.split(",")[0].strip()
                    if is_valid_ip(client_ip):
                        return client_ip
                
                # Check X-Real-IP header
                real_ip = request.headers.get("X-Real-IP")
                if real_ip and is_valid_ip(real_ip):
                    return real_ip
                
                # Fall back to direct client host
                if request.client:
                    client_host = request.client.host
                    if is_valid_ip(client_host):
                        return client_host
                
                return None
            
            @app.middleware("http")
            async def ip_filter_middleware(request: Request, call_next):
                # Skip filtering if not enabled
                if not enable_filter:
                    return await call_next(request)
                
                # Get client IP
                client_ip = get_client_ip(request)
                
                if not client_ip:
                    # Could not determine client IP, allow by default or block?
                    # For security, you might want to block, but for flexibility, we'll allow
                    # You can change this behavior if needed
                    return await call_next(request)
                
                # Check if IP is in disallowed list
                if disallowed_ips_set and client_ip in disallowed_ips_set:
                    return Response(
                        content="Access denied: Your IP address is not allowed",
                        status_code=403
                    )
                
                # If whitelist mode is enabled, check if IP is in allowed list
                if whitelist_mode:
                    if not allowed_ips_set:
                        # Whitelist mode enabled but no allowed IPs configured
                        # Allow by default (or block if you prefer)
                        return await call_next(request)
                    
                    if client_ip not in allowed_ips_set:
                        return Response(
                            content="Access denied: Your IP address is not in the allowed list",
                            status_code=403
                        )
                
                # IP passed all checks, proceed with request
                return await call_next(request)
            
            return app

        return {}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Middleware error: {str(e)}")


# Middleware: CORS Middleware
# Slug: cors_middleware
async def cors_middleware_middleware(request: Request) -> Dict[str, Any]:
    """
    CORS Middleware
    Generated from middleware ID: mid_f940b2cb33c14eb9a805cb6e10aa49b8
    """
    try:
        def setup_cors_middleware(app: FastAPI):
            """
            Setup CORS middleware with configuration from environment variables
            """
        
            # Get CORS configuration from environment variables
            origins = os.getenv("CORS_ORIGIN", "*").split(",")
            methods = os.getenv("CORS_METHOD", "GET,POST,PUT,DELETE,OPTIONS").split(",")
            allowed_headers = os.getenv("CORS_HEADERS", "*").split(",")
            exposed_headers = os.getenv("CORS_EXPOSED_HEADERS", "").split(",") if os.getenv("CORS_EXPOSED_HEADERS") else []
            credentials = os.getenv("CORS_CREDENTIALS", "false").lower() == "true"
            max_age = int(os.getenv("CORS_MAX_AGE", "3600"))
        
            # Add CORS middleware
            app.add_middleware(
                CORSMiddleware,
                allow_origins=origins,
                allow_credentials=credentials,
                allow_methods=methods,
                allow_headers=allowed_headers,
                expose_headers=exposed_headers,
                max_age=max_age,
            )
        
            return app

        return {}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Middleware error: {str(e)}")


# Middleware: Request Logger Middleware
# Slug: request_logger_middleware
async def request_logger_middleware_middleware(request: Request) -> Dict[str, Any]:
    """
    Request Logger Middleware
    Generated from middleware ID: mid_7557834e97c341159443a75042d1439e
    """
    try:
        import os
        import time
        import logging
        import json
        from fastapi import FastAPI, Request, Response
        from typing import Dict, Any
        
        # Configure logging
        logging.basicConfig(level=logging.INFO)
        logger = logging.getLogger(__name__)
        
        def setup_request_logger_middleware(app: FastAPI) -> FastAPI:
            """
            Setup Request Logger middleware with configurable logging fields
            """
            
            # Get configuration from environment variables
            log_method = os.getenv("REQUEST_LOG_METHOD", "true").lower() == "true"
            log_status = os.getenv("REQUEST_LOG_STATUS", "true").lower() == "true"
            log_headers = os.getenv("REQUEST_LOG_HEADERS", "false").lower() == "true"
            log_body = os.getenv("REQUEST_LOG_BODY", "false").lower() == "true"
            log_url = os.getenv("REQUEST_LOG_URL", "true").lower() == "true"
            log_response_time = os.getenv("REQUEST_LOG_RESPONSE_TIME", "true").lower() == "true"
            log_query_params = os.getenv("REQUEST_LOG_QUERY_PARAMS", "false").lower() == "true"
            log_level = os.getenv("REQUEST_LOG_LEVEL", "INFO").upper()
            
            # Set log level
            numeric_level = getattr(logging, log_level, logging.INFO)
            logger.setLevel(numeric_level)
            
            @app.middleware("http")
            async def request_logger_middleware(request: Request, call_next):
                # Record start time
                start_time = time.time()
                
                # Extract request information
                method = request.method
                url = str(request.url)
                path = request.url.path
                query_params = dict(request.query_params)
                headers = dict(request.headers)
                
                # Get request body if needed
                body = None
                if log_body and request.method in ["POST", "PUT", "PATCH"]:
                    try:
                        body_bytes = await request.body()
                        if body_bytes:
                            body = body_bytes.decode('utf-8')
                            # Try to parse as JSON for better formatting
                            try:
                                body = json.loads(body)
                            except json.JSONDecodeError:
                                pass  # Keep as string if not valid JSON
                    except Exception:
                        body = "[Unable to read body]"
                
                # Process request
                response = await call_next(request)
                
                # Calculate response time
                process_time = time.time() - start_time
                response_time_ms = round(process_time * 1000, 3)
                
                # Build log message components
                log_parts = []
                
                if log_method:
                    log_parts.append(method)
                
                if log_url:
                    log_parts.append(path)
                
                if log_status:
                    log_parts.append(str(response.status_code))
                
                if log_response_time:
                    log_parts.append(f"{response_time_ms} ms")
                
                # Add additional info if enabled
                additional_info = []
                
                if log_query_params and query_params:
                    additional_info.append(f"query={query_params}")
                
                if log_headers and headers:
                    # Filter sensitive headers
                    filtered_headers = {k: v for k, v in headers.items() 
                                      if k.lower() not in ['authorization', 'cookie', 'x-api-key']}
                    if filtered_headers:
                        additional_info.append(f"headers={filtered_headers}")
                
                if log_body and body is not None:
                    # Truncate large bodies
                    body_str = str(body)
                    if len(body_str) > 500:
                        body_str = body_str[:500] + "... [truncated]"
                    additional_info.append(f"body={body_str}")
                
                # Combine all parts
                log_message = " ".join(log_parts)
                if additional_info:
                    log_message += " - " + " | ".join(additional_info)
                
                # Log the request
                if response.status_code >= 500:
                    logger.error(log_message)
                elif response.status_code >= 400:
                    logger.warning(log_message)
                else:
                    logger.info(log_message)
                
                # Add response time header
                response.headers["X-Process-Time"] = str(response_time_ms)
                
                return response
            
            return app

        return {}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Middleware error: {str(e)}")



# Middleware Group Dependency Functions

async def default_dependency(request: Request) -> Dict[str, Any]:
    """
    Dependency function for middleware group: default
    Executes all middlewares in the group in sequence
    """
    result = {}
    
    # Execute ip-filter-middleware
    middleware_result = await ip-filter-middleware_middleware(request)
    if isinstance(middleware_result, dict):
        result.update(middleware_result)
        # Store middleware variables in request.state for API handlers to access
        for key, value in middleware_result.items():
            setattr(request.state, key, value)
    
    # Execute request_logger_middleware
    middleware_result = await request_logger_middleware_middleware(request)
    if isinstance(middleware_result, dict):
        result.update(middleware_result)
        # Store middleware variables in request.state for API handlers to access
        for key, value in middleware_result.items():
            setattr(request.state, key, value)
    
    # Execute cors_middleware
    middleware_result = await cors_middleware_middleware(request)
    if isinstance(middleware_result, dict):
        result.update(middleware_result)
        # Store middleware variables in request.state for API handlers to access
        for key, value in middleware_result.items():
            setattr(request.state, key, value)
    

    return result

