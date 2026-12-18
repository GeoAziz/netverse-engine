import logging

from fastapi import HTTPException, Request
from redis.exceptions import RedisError

from services.message_queue import message_queue

logger = logging.getLogger(__name__)

RATE_LIMIT_WINDOW_SECONDS = 10
RATE_LIMIT_MAX_REQUESTS = 5


async def enforce_rate_limit(request: Request, scope: str) -> None:
    client_ip = request.client.host if request.client else "unknown"
    key = f"api:rate_limit:{scope}:{client_ip}"
    try:
        request_count = await message_queue.increment_rate_limit(
            key, RATE_LIMIT_WINDOW_SECONDS
        )
    except (RedisError, RuntimeError) as exc:
        logger.exception("Unable to enforce %s rate limit", scope)
        raise HTTPException(
            status_code=503, detail="Rate limiting is unavailable"
        ) from exc

    if request_count > RATE_LIMIT_MAX_REQUESTS:
        raise HTTPException(
            status_code=429,
            detail="Too many requests. Please slow down.",
        )
