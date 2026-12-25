import asyncio
import logging
from typing import Optional

from mitmproxy import options
from mitmproxy.addons import core
from mitmproxy.tools.dump import DumpMaster

logger = logging.getLogger(__name__)


class SimpleProxy:
    def __init__(self, listen_host: str = "127.0.0.1", listen_port: int = 8081):
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.master: Optional[DumpMaster] = None
        self._task: Optional[asyncio.Task] = None

    @property
    def is_running(self) -> bool:
        return self._task is not None and not self._task.done()

    async def start(self):
        if self.master is not None:
            return
        opts = options.Options(listen_host=self.listen_host, listen_port=self.listen_port)
        self.master = DumpMaster(opts, with_termlog=False, with_dumper=False)
        self.master.addons.add(core.Core())
        try:
            await asyncio.to_thread(self.master.run)
        finally:
            self.master = None

    def start_background(self) -> bool:
        if self.is_running:
            return False
        self._task = asyncio.create_task(self.start())
        return True

    async def shutdown(self):
        if self.master:
            await asyncio.to_thread(self.master.shutdown)
            self.master = None
        if self._task and not self._task.done():
            try:
                await self._task
            except Exception as e:
                logger.warning(f"Proxy task ended with error during shutdown: {e}")
        self._task = None


proxy_engine = SimpleProxy()
