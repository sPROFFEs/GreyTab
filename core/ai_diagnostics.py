"""Bounded, cancellable model connection tests independent of the extension worker."""

import asyncio
from dataclasses import dataclass, field
import json
import logging
from uuid import uuid4

from core.ai_connection import AIAgentError


class BusyConnectionTests(Exception):
    """Too many connection tests are already running."""


@dataclass
class ConnectionTest:
    state: dict = field(default_factory=lambda: {"state": "running", "phase": "starting"})
    task: asyncio.Task | None = None
    finished_at: float | None = None


class ConnectionTests:
    MAX_RESULTS = 16
    MAX_RUNNING = 2
    RETENTION = 300

    def __init__(self):
        self.items = {}

    def _expire(self):
        now = asyncio.get_running_loop().time()
        for test_id, item in list(self.items.items()):
            if item.finished_at is not None and now - item.finished_at >= self.RETENTION:
                del self.items[test_id]

    def start(self, client, config):
        self._expire()
        finished = [test_id for test_id, item in self.items.items() if item.finished_at is not None]
        if len(self.items) - len(finished) >= self.MAX_RUNNING:
            raise BusyConnectionTests()
        if len(self.items) >= self.MAX_RESULTS:
            del self.items[finished[0]]
        test_id = uuid4().hex
        item = self.items[test_id] = ConnectionTest()
        item.task = asyncio.create_task(self._run(item, client, config))
        return test_id

    async def _run(self, item, client, config):
        def progress(phase):
            item.state["phase"] = phase

        try:
            async with asyncio.timeout(config["timeout_seconds"] + 2):
                result = await client.test_connection(config, progress=progress)
            item.state = {"state": "complete", "result": result}
        except AIAgentError as error:
            item.state = {"state": "failed", "error": {"kind": error.kind, "message": str(error),
                          "upstream_status": error.upstream_status}}
        except TimeoutError:
            item.state = {"state": "failed", "error": {"kind": "timeout", "message": "The connection test timed out."}}
        except asyncio.CancelledError:
            item.state = {"state": "cancelled"}
            raise
        except Exception as error:
            logging.getLogger(__name__).error("Model connection test failed internally (%s)", type(error).__name__)
            item.state = {"state": "failed", "error": {"kind": "internal", "message": "The connection test failed."}}
        finally:
            item.finished_at = asyncio.get_running_loop().time()

    def status(self, test_id):
        self._expire()
        item = self.items.get(test_id)
        return item.state if item else None

    def cancel(self, test_id):
        item = self.items.get(test_id)
        if item and item.state["state"] == "running":
            item.task.cancel()
            item.state = {"state": "cancelled"}
            item.finished_at = asyncio.get_running_loop().time()
        return item.state if item else None

    async def close(self):
        tasks = [item.task for item in self.items.values() if not item.task.done()]
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        self.items.clear()


async def read_chat_events(response, limit):
    """Reduce only the primary chat choice to a normal completion, without preserving reasoning."""
    pending = bytearray()
    event = []
    parts = []
    message = {}
    seen = False
    read = 0

    def add_event():
        nonlocal seen
        raw = b"\n".join(event)
        event.clear()
        if raw == b"[DONE]":
            return "done"
        data = json.loads(raw)
        if not isinstance(data, dict) or data.get("error"):
            raise AIAgentError("The provider sent an error in the chat stream.", kind="protocol")
        choices = data.get("choices")
        if not isinstance(choices, list):
            raise AIAgentError("The endpoint did not send Chat Completions events.", kind="protocol")
        for choice in choices:
            if not isinstance(choice, dict) or choice.get("index", 0) != 0:
                continue
            delta = choice.get("delta")
            if not isinstance(delta, dict):
                continue
            seen = True
            content = delta.get("content")
            if isinstance(content, str):
                parts.append(content)
            for name in ("reasoning", "reasoning_content", "refusal", "tool_calls", "function_call"):
                if delta.get(name):
                    message[name] = True
            if isinstance(choice.get("finish_reason"), str):
                return choice["finish_reason"]
        return None

    def completion(finish=None):
        if not seen:
            raise AIAgentError("The endpoint returned an empty chat stream.", kind="protocol")
        return {"choices": [{"message": {**message, "content": "".join(parts)}, "finish_reason": finish}]}

    async for chunk in response.aiter_bytes():
        read += len(chunk)
        if read > limit:
            raise AIAgentError("The model response exceeded the 2 MiB limit.", kind="protocol")
        pending.extend(chunk)
        lines = pending.split(b"\n")
        pending = lines.pop()
        for line in lines:
            line = line.rstrip(b"\r")
            if line.startswith(b"data:"):
                event.append(line[5:].lstrip(b" "))
            elif not line and event:
                finish = add_event()
                if finish:
                    return completion(None if finish == "done" else finish)
    if pending.startswith(b"data:"):
        event.append(pending[5:].strip())
    if event:
        finish = add_event()
        if finish:
            return completion(None if finish == "done" else finish)
    raise AIAgentError("The chat stream closed before it sent a finish event.", kind="protocol")
