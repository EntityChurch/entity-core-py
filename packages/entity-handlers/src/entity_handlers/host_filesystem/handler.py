"""Operation dispatcher for the ``host/filesystem`` handler.

The handler binds at the literal prefix ``host/filesystem`` per the §3.1
manifest spec; the manifest's ``pattern`` field is identical
advertisement. Operations are domain names (``read`` / ``write`` /
``list`` / ``delete`` / ``watch``) — not entity system names — because
the handler translates between filesystem and entity-tree worlds and
its operations belong to the filesystem domain.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any, Awaitable, Callable

from entity_core.handlers.context import HandlerContext

from entity_handlers._common import error_response
from entity_handlers.host_filesystem.get_request import handle_get_request
from entity_handlers.host_filesystem.inotify import inotify_available
from entity_handlers.host_filesystem.watcher import handle_watch
from entity_handlers.host_filesystem.operations import (
    handle_delete,
    handle_list,
    handle_read,
    handle_write,
)

if TYPE_CHECKING:
    from entity_handlers.host_filesystem.extension import HostFilesystemExtension

logger = logging.getLogger(__name__)


HOST_FILESYSTEM_HANDLER_PATTERN: str = "host/filesystem"
"""Per §4.9 (GUIDE-EXTENSION-DEVELOPMENT) registration discipline: the
handler binds at the literal prefix; the manifest's ``pattern`` field
advertises the spec glob (here identical: ``host/filesystem``). The
dispatcher walks back from the request path to find this prefix.
"""


HandlerFn = Callable[
    [str, str, dict[str, Any], HandlerContext], Awaitable[dict[str, Any]]
]


def build_handler(extension: "HostFilesystemExtension") -> HandlerFn:
    """Bind an :class:`HostFilesystemExtension` into a dispatch function.

    Returns a coroutine that the peer's handler registry calls per
    EXECUTE. The closure captures ``extension`` so the operations can
    read root mappings and the recent-write tracker without threading
    them through the call signature.
    """

    async def host_filesystem_handler(
        path: str,
        operation: str,
        params: dict[str, Any],
        ctx: HandlerContext,
    ) -> dict[str, Any]:
        params_data: dict[str, Any] = {}
        if isinstance(params, dict):
            inner = params.get("data")
            params_data = inner if isinstance(inner, dict) else params

        if operation == "read":
            return await handle_read(extension, ctx)
        if operation == "write":
            return await handle_write(extension, params_data, ctx)
        if operation == "list":
            return await handle_list(extension, params_data, ctx)
        if operation == "delete":
            return await handle_delete(extension, ctx)
        if operation == "get-request":
            # v1.6 DRAFT 4 §3.2: a mounted file's bytes, read through its path.
            return await handle_get_request(extension, params_data, ctx)
        if operation == "watch" and inotify_available():
            # §4.5. §10.1: only where a platform-native watcher runs; on any
            # other host the manifest omits it and this is §3.3's 501.
            return await handle_watch(extension, params_data, ctx)

        # §3.3's 501 row: the default, never the `unknown_operation` synonym.
        return error_response(
            501,
            "unsupported_operation",
            f"host/filesystem handler does not support operation: {operation}",
        )

    return host_filesystem_handler


# Convenience: a bare dispatcher with no extension binding. Useful for
# tests that mount the handler manually; the closure builder above is
# what production wiring uses.
async def host_filesystem_handler(  # type: ignore[misc]
    path: str,
    operation: str,
    params: dict[str, Any],
    ctx: HandlerContext,
) -> dict[str, Any]:
    """Stub dispatcher used only for module-level imports.

    Production wiring uses :func:`build_handler` to bind an extension;
    this stub returns a 501 if called without the extension, surfacing
    the misconfiguration loudly instead of silently 404-ing.
    """
    # `extension_not_bound` was a spelling this seat minted; `EXTENSION-
    # LOCAL-FILES` declares no error-code table, so under 0.8.2.7 ruling 2
    # there is no defined more-specific code to escape to and the row's
    # default is mandatory. The message carries the diagnosis the code used to.
    return error_response(
        501,
        "unsupported_operation",
        "host/filesystem handler invoked without a HostFilesystemExtension; "
        "use HostFilesystemExtension.handler() to build a bound dispatcher",
    )


__all__ = [
    "HOST_FILESYSTEM_HANDLER_PATTERN",
    "build_handler",
    "host_filesystem_handler",
]
