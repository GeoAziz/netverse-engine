# src/backend/services/message_queue.py

import asyncio
import json
import logging
from typing import Dict, Any, Callable, Optional
import redis.asyncio as redis
from core.config import settings

logger = logging.getLogger(__name__)

class MessageQueueService:
    """
    Redis-based message queue service for handling packet data pipeline.
    """
    
    def __init__(self):
        self.redis_client: Optional[redis.Redis] = None
        self.subscribers = {}
        
    async def initialize(self):
        """Initialize Redis connection."""
        try:
            self.redis_client = redis.from_url(settings.REDIS_URL)
            await self.redis_client.ping()
            logger.info("Redis connection established successfully")
        except Exception as e:
            logger.error(f"Failed to connect to Redis: {e}")
            self.redis_client = None
    
    async def publish_packet_data(self, channel: str, packet_data: Dict[str, Any]) -> bool:
        """
        Publish packet data to a Redis channel.
        
        Args:
            channel: Redis channel name
            packet_data: Packet information dictionary
            
        Returns:
            bool: True if successful, False otherwise
        """
        if not self.redis_client:
            logger.error("Redis client not initialized")
            return False
            
        try:
            message = json.dumps(packet_data)
            await self.redis_client.publish(channel, message)
            return True
        except Exception as e:
            logger.error(f"Failed to publish message: {e}")
            return False
    
    async def subscribe_to_channel(self, channel: str, callback: Callable[[Dict[str, Any]], None]):
        """
        Subscribe to a Redis channel and process messages with callback.
        
        Args:
            channel: Redis channel name
            callback: Function to process received messages
        """
        if not self.redis_client:
            logger.error("Redis client not initialized")
            return
            
        try:
            pubsub = self.redis_client.pubsub()
            await pubsub.subscribe(channel)
            
            logger.info(f"Subscribed to channel: {channel}")
            
            async for message in pubsub.listen():
                if message['type'] == 'message':
                    try:
                        data = json.loads(message['data'])
                        await callback(data)  # Make callback async
                    except json.JSONDecodeError as e:
                        logger.error(f"Failed to decode message: {e}")
                    except Exception as e:
                        logger.error(f"Error processing message: {e}")
                        
        except Exception as e:
            logger.error(f"Failed to subscribe to channel {channel}: {e}")
        finally:
            if 'pubsub' in locals():
                await pubsub.close()
    
    async def publish_stream_event(
        self, stream: str, event_data: Dict[str, Any], maxlen: int = 100000
    ) -> Optional[str]:
        """Publish a security-critical event to a durable Redis Stream."""
        if not self.redis_client:
            return None
        try:
            return await self.redis_client.xadd(
                stream,
                {"payload": json.dumps(event_data)},
                maxlen=maxlen,
                approximate=True,
            )
        except Exception as e:
            logger.error(f"Failed to publish to stream {stream}: {e}")
            return None

    async def persist_trace_command(
        self, trace_id: str, trace_data: Dict[str, Any], command: Dict[str, Any]
    ) -> Optional[str]:
        """Atomically persist trace state and enqueue its signed command."""
        if not self.redis_client:
            return None
        try:
            async with self.redis_client.pipeline(transaction=True) as pipe:
                pipe.hset("obs:traces", trace_id, json.dumps(trace_data))
                pipe.xadd(
                    "obs:commands",
                    {"payload": json.dumps(command)},
                    maxlen=100000,
                    approximate=True,
                )
                results = await pipe.execute()
            return results[1]
        except Exception as e:
            logger.error("Failed to atomically persist trace command: %s", e)
            return None

    async def increment_rate_limit(self, key: str, window_seconds: int) -> int:
        """Atomically increment a Redis counter with a first-use expiry."""
        if not self.redis_client:
            raise RuntimeError("Redis is unavailable")
        script = """
        local count = redis.call('INCR', KEYS[1])
        if count == 1 then
            redis.call('EXPIRE', KEYS[1], ARGV[1])
        end
        return count
        """
        result = await self.redis_client.eval(script, 1, key, window_seconds)
        return int(result)

    async def close(self):
        """Close Redis connection."""
        if self.redis_client:
            await self.redis_client.close()


# Global instance
message_queue = MessageQueueService()
