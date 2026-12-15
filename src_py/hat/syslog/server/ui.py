"""Web server implementation"""

import collections
import contextlib
import importlib.resources
import logging
import string
import typing
import urllib.parse

import aiohttp.web

from hat import aio
from hat import json
from hat.drivers import juggler
from hat.drivers import net

from hat.syslog.server import common
from hat.syslog.server import encoder
import hat.syslog.server.backend


mlog: logging.Logger = logging.getLogger(__name__)
"""Module logger"""


class _FilterEvent(typing.NamedTuple):
    filter: common.Filter


class _EntriesEvent(typing.NamedTuple):
    entries: list[common.Entry]


class _DeleteEvent(typing.NamedTuple):
    pass


_Event: typing.TypeAlias = _FilterEvent | _EntriesEvent | _DeleteEvent


async def create_web_server(addr: str,
                            backend: hat.syslog.server.backend.Backend,
                            *,
                            max_results_limit: int = 200,
                            autoflush_delay: float = 0.2
                            ) -> 'WebServer':
    """Create web server"""
    srv = WebServer()
    srv._backend = backend
    srv._max_results_limit = max_results_limit
    srv._event_queues = collections.defaultdict(aio.Queue)

    exit_stack = contextlib.ExitStack()
    try:
        ui_path = exit_stack.enter_context(
            importlib.resources.as_file(
                importlib.resources.files(__package__) / 'ui'))

        url = urllib.parse.urlparse(addr)
        srv._srv = await juggler.listen(
            addr=net.TcpAddress(url.hostname, url.port),
            connection_cb=srv._connection_loop,
            request_cb=srv._on_request,
            static_dir=ui_path,
            autoflush_delay=autoflush_delay,
            additional_routes=[aiohttp.web.get('/backup',
                                               srv._backup_handler)])

    except BaseException:
        exit_stack.close()
        raise

    srv.async_group.spawn(aio.call_on_cancel, exit_stack.close)

    mlog.debug("web server listening on %s", addr)
    return srv


class WebServer(aio.Resource):

    @property
    def async_group(self) -> aio.Group:
        """Async group"""
        return self._srv.async_group

    def notify_entries(self, entries: list[common.Entry]):
        self._put_event(_EntriesEvent(entries=entries))

    def notify_delete(self):
        self._put_event(_DeleteEvent())

    async def _connection_loop(self, conn: juggler.Connection):
        mlog.debug("new connection")
        event_queue = self._event_queues[conn]

        try:
            flt = common.Filter(max_results=self._max_results_limit)
            flt, entries_json = await _process_event(
                conn, self._backend, flt, [], _FilterEvent(filter=flt))

            while True:
                event = await event_queue.get()
                flt, entries_json = await _process_event(
                    conn, self._backend, flt, entries_json, event)

        except Exception as e:
            mlog.error("connection error: %s", e, exc_info=e)

        finally:
            mlog.debug("closing connection")
            conn.close()
            self._event_queues.pop(conn, None)

    def _on_request(self,
                    conn: juggler.Connection,
                    name: str,
                    data: json.Data):
        if name != 'filter':
            raise Exception('invalid request name')

        flt = encoder.filter_from_json(data)
        if (flt.max_results is None or
                flt.max_results > self._max_results_limit):
            flt = flt._replace(max_results=self._max_results_limit)

        self._event_queues[conn].put_nowait(_FilterEvent(filter=flt))

    def _put_event(self, event: _Event):
        for event_queue in self._event_queues.values():
            event_queue.put_nowait(event)

    async def _backup_handler(self,
                              request: aiohttp.web.Request
                              ) -> aiohttp.web.StreamResponse:
        response = aiohttp.web.StreamResponse()
        response.content_type = 'application/octet-stream'
        await response.prepare(request)

        flt = common.Filter(max_results=256)

        while True:
            entries = await self._backend.query(flt)
            if not entries:
                break

            data = ''.join(json.encode(encoder.entry_to_json(entry)) + '\n'
                           for entry in entries)
            await response.write(data.encode('utf-8'))

            flt = flt._replace(last_id=entries[-1].id - 1)

        await response.write_eof()

        return response


async def _process_event(conn: juggler.Connection,
                         backend: hat.syslog.server.backend.Backend,
                         flt: common.Filter,
                         entries_json: list[json.Data],
                         event: _Event
                         ) -> tuple[common.Filter, list[json.Data]]:
    if isinstance(event, _FilterEvent):
        mlog.debug('setting new filter: %s', event.filter)
        flt = event.filter
        entries_json = await _query_backend(backend, flt)

    elif isinstance(event, _DeleteEvent):
        entries_json = await _query_backend(backend, flt)

    elif isinstance(event, _EntriesEvent):
        last_entry_id = entries_json[0]['id'] if entries_json else 0
        new_entries_json = [encoder.entry_to_json(entry)
                            for entry in event.entries
                            if entry.id > last_entry_id and
                            _match_filter(flt, entry)]
        entries_json = (new_entries_json + entries_json)[:flt.max_results]

    else:
        raise TypeError('unsupported connection event')

    state = {'filter': encoder.filter_to_json(flt),
             'entries': entries_json}

    if backend.first_id is not None:
        state['first_id'] = backend.first_id

    if backend.last_id is not None:
        state['last_id'] = backend.last_id

    conn.state.set([], state)

    return flt, entries_json


async def _query_backend(backend: hat.syslog.server.backend.Backend,
                         flt: common.Filter
                         ) -> list[json.Data]:
    entries = await backend.query(flt)
    return [encoder.entry_to_json(entry) for entry in entries]


def _match_filter(flt: common.Filter, entry: common.Entry) -> bool:
    if flt.last_id is not None and entry.id > flt.last_id:
        return False

    if (flt.entry_timestamp_from is not None and
            entry.timestamp < flt.entry_timestamp_from):
        return False

    if (flt.entry_timestamp_to is not None and
            entry.timestamp > flt.entry_timestamp_to):
        return False

    if flt.facility is not None and entry.msg.facility != flt.facility:
        return False

    if flt.severity is not None and entry.msg.severity != flt.severity:
        return False

    return all(_match_str_filter(getattr(flt, name), getattr(entry.msg, name))
               for name in ('hostname', 'app_name', 'procid', 'msgid', 'msg'))


def _match_str_filter(value_filter: str | None, value: str | None) -> bool:
    if value_filter is None:
        return True

    if value is None:
        return False

    return (value_filter.translate(_ascii_lower_table) in
            value.translate(_ascii_lower_table))


_ascii_lower_table = str.maketrans(string.ascii_uppercase,
                                   string.ascii_lowercase)
