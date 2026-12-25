# src/backend/main.py

import asyncio
import logging
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.responses import Response
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Histogram, generate_latest
from starlette.middleware.base import RequestResponseEndpoint
from starlette.requests import Request
from api_gateway.endpoints import (
    auth,
    logs,
    websockets,
    control,
    proxy,
    ai_analysis,
    threat_feeds,
    siem,
    alerts,
    devices,
    control_device,
    users,
    incidents,
    network,
    detection_rules,
    enforcement,
    agents,
    ai_assistant,
    agent_gateway,
    operations,
    analysis,
    viewer,
    stakeholder,
    guest,
    platform_admin,
    responder,
    incidents_v2,
    command,
)
from core.config import settings
from services import firebase_admin
import firebase_admin as fb_admin
from services.message_queue import message_queue
from services.network_capture import network_capture
from starlette.middleware.cors import CORSMiddleware

# Set up logging
logging.basicConfig(level=logging.INFO, format='%(levelname)s:%(name)s:%(message)s')
logger = logging.getLogger(__name__)

HTTP_REQUESTS = Counter(
    "netverse_http_requests",
    "HTTP requests handled by the backend.",
    ("method", "path", "status"),
)
HTTP_REQUEST_DURATION = Histogram(
    "netverse_http_request_duration_seconds",
    "HTTP request duration in seconds.",
    ("method", "path"),
)

# Initialize Firebase Admin SDK - this is crucial to do before anything else
firebase_admin.initialize_firebase_admin()

@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Handles application startup and shutdown events.
    """
    # Startup
    logger.info("🔥 Starting Zizo_NetVerse Backend Engine...")
    try:
        await message_queue.initialize()
        logger.info("✅ Message queue initialized")
        
        if settings.CAPTURE_ENABLED:
            logger.info("🎯 Starting packet capture service...")
            asyncio.create_task(network_capture.start_capture())
        else:
            logger.info("📊 Packet capture disabled in configuration.")
            
        logger.info("🚀 All services initialized successfully!")
    except Exception as e:
        logger.error(f"❌ Error during startup: {e}")
        # Optionally, you could raise the error to prevent startup
        # raise e

    yield

    # Shutdown
    logger.info("🛑 Shutting down Zizo_NetVerse Backend Engine...")
    try:
        if network_capture.is_capturing:
            network_capture.stop_capture()
        await message_queue.close()
        logger.info("✅ Clean shutdown completed")
    except Exception as e:
        logger.error(f"❌ Error during shutdown: {e}")


app = FastAPI(
    title=settings.PROJECT_NAME,
    openapi_url=f"{settings.API_V1_STR}/openapi.json",
    description="Zizo_NetVerse Backend Engine - Advanced Cybersecurity Command Deck",
    version="1.0.0",
    lifespan=lifespan
)


@app.middleware("http")
async def collect_http_metrics(
    request: Request, call_next: RequestResponseEndpoint
) -> Response:
    if request.url.path == "/metrics":
        return await call_next(request)

    started_at = time.perf_counter()
    status_code = 500
    try:
        response = await call_next(request)
        status_code = response.status_code
        return response
    finally:
        route = request.scope.get("route")
        route_path = getattr(route, "path", "unmatched")
        HTTP_REQUESTS.labels(request.method, route_path, str(status_code)).inc()
        HTTP_REQUEST_DURATION.labels(request.method, route_path).observe(
            time.perf_counter() - started_at
        )


# Set all CORS enabled origins
if settings.cors_origins_list:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )


@app.get("/", tags=["Root"])
async def read_root():
    return {
        "message": "🚀 Welcome to the Zizo_NetVerse Backend Engine!",
        "status": "operational",
        "version": "1.0.0",
        "documentation": "/docs"
    }


@app.get("/health", tags=["Health"])
async def health_check():
    """Health check endpoint for monitoring."""
    return {
        "status": "healthy",
        "services": {
            "firebase": "connected" if fb_admin._apps else "disconnected",
            "capture": "ready" if network_capture else "unavailable",
            "message_queue": "ready" if message_queue.redis_client else "unavailable"
        }
    }


@app.get("/health/live", tags=["Health"])
async def health_live():
    """Liveness probe: returns 200 if FastAPI process is responsive."""
    return {"status": "alive"}


@app.get("/health/ready", tags=["Health"])
async def health_ready():
    """Readiness probe: verifies core dependencies (Firebase, Redis, InfluxDB) and reports sensor state."""
    from fastapi.responses import JSONResponse
    from services.database import influxdb_service

    firebase_ok = bool(fb_admin._apps)

    redis_ok = False
    if message_queue.redis_client:
        try:
            redis_ok = bool(await message_queue.redis_client.ping())
        except Exception:
            redis_ok = False

    influx_ok = False
    if getattr(influxdb_service, "client", None):
        try:
            influx_ok = bool(influxdb_service.client.ping())
        except Exception:
            influx_ok = False

    if not settings.CAPTURE_ENABLED:
        sensor_state = "disabled"
    elif network_capture and getattr(network_capture, "is_capturing", False):
        sensor_state = "running"
    else:
        sensor_state = "degraded"

    ready = firebase_ok and redis_ok and influx_ok
    payload = {
        "status": "ready" if ready else "degraded",
        "dependencies": {
            "firebase": "connected" if firebase_ok else "disconnected",
            "redis": "connected" if redis_ok else "disconnected",
            "influxdb": "connected" if influx_ok else "disconnected",
        },
        "sensor": {
            "capture": sensor_state,
            "interface": settings.NETWORK_INTERFACE,
        },
    }
    return JSONResponse(status_code=200 if ready else 503, content=payload)


@app.get("/metrics", include_in_schema=False)
async def metrics():
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


# Include routers from the api_gateway
app.include_router(auth.router, prefix=settings.API_V1_STR, tags=["Authentication"])
app.include_router(logs.router, prefix=settings.API_V1_STR, tags=["Network Logs"])
app.include_router(websockets.router, prefix=settings.API_V1_STR, tags=["WebSocket Streaming"])
app.include_router(control.router, prefix=settings.API_V1_STR, tags=["Control"])
app.include_router(proxy.router, prefix=settings.API_V1_STR, tags=["Proxy"])
app.include_router(ai_analysis.router, prefix=settings.API_V1_STR, tags=["AI Analysis"])
app.include_router(threat_feeds.router, prefix=settings.API_V1_STR, tags=["Threat Feeds"])
app.include_router(siem.router, prefix=settings.API_V1_STR, tags=["SIEM Integration"])
app.include_router(alerts.router, prefix=settings.API_V1_STR, tags=["Alerts"])
app.include_router(devices.router, prefix=settings.API_V1_STR, tags=["Devices"])
app.include_router(control_device.router, prefix=settings.API_V1_STR, tags=["Device Control"])
app.include_router(users.router, prefix=settings.API_V1_STR, tags=["User Management"])
app.include_router(incidents.router, prefix=settings.API_V1_STR, tags=["Incident Management"])
app.include_router(network.router, prefix=settings.API_V1_STR, tags=["Network"])
app.include_router(detection_rules.router, prefix=settings.API_V1_STR, tags=["Detection Rules"])
app.include_router(enforcement.router, prefix=settings.API_V1_STR, tags=["Enforcement"])
app.include_router(agents.router, prefix=settings.API_V1_STR, tags=["Agent Registry"])
app.include_router(ai_assistant.router, prefix=settings.API_V1_STR, tags=["AI Assistant"])
app.include_router(agent_gateway.router)
app.include_router(operations.router, prefix=f"{settings.API_V1_STR}/operations", tags=["Operations"])
app.include_router(analysis.router, prefix=f"{settings.API_V1_STR}/analysis", tags=["Analysis"])
app.include_router(viewer.router, prefix=settings.API_V1_STR, tags=["Viewer"])
app.include_router(stakeholder.router, prefix=settings.API_V1_STR, tags=["Stakeholder"])
app.include_router(guest.router, prefix=settings.API_V1_STR, tags=["Guest"])
app.include_router(platform_admin.router, prefix=settings.API_V1_STR, tags=["Platform Admin"])
app.include_router(responder.router, prefix=settings.API_V1_STR, tags=["Responder"])
app.include_router(incidents_v2.router, prefix=f"{settings.API_V1_STR}/shared-incidents", tags=["Shared Incidents"])
app.include_router(command.router, prefix=settings.API_V1_STR, tags=["Command"])

from services.northstar_seed import seed_northstar_default_org
seed_northstar_default_org("default")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8000,
        reload=True,
        log_level="info"
    )
