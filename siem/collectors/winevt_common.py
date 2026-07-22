"""Shared helpers for reading Windows Event Log channels via the modern
Evt* API (works for classic channels like Security/System/Application and
custom channels like Microsoft-Windows-Sysmon/Operational).

Uses a persisted bookmark (per channel) so repeated polls only return new
events - this is our "cursor" stored in the collector_state table.
"""
import logging
import xml.etree.ElementTree as ET

log = logging.getLogger("siem.winevt")

try:
    import win32evtlog
    import pywintypes
    AVAILABLE = True
except ImportError:
    AVAILABLE = False

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

LEVEL_MAP = {
    1: "critical",
    2: "error",
    3: "warning",
    4: "info",
    5: "verbose",
    0: "info",
}


def _render(xml_str):
    root = ET.fromstring(xml_str)
    system = root.find("e:System", NS)
    event_id_el = system.find("e:EventID", NS)
    event_id = event_id_el.text if event_id_el is not None else None
    level_el = system.find("e:Level", NS)
    level = int(level_el.text) if level_el is not None and level_el.text else 4
    provider_el = system.find("e:Provider", NS)
    provider = provider_el.get("Name") if provider_el is not None else None
    computer_el = system.find("e:Computer", NS)
    computer = computer_el.text if computer_el is not None else None
    time_el = system.find("e:TimeCreated", NS)
    time_created = time_el.get("SystemTime") if time_el is not None else None

    data = {}
    event_data = root.find("e:EventData", NS)
    if event_data is not None:
        for d in event_data.findall("e:Data", NS):
            name = d.get("Name")
            if name:
                data[name] = d.text
    user_data = root.find("e:UserData", NS)
    if user_data is not None:
        for child in user_data.iter():
            tag = child.tag.split("}")[-1]
            if child.text and child.text.strip() and tag not in data:
                data[tag] = child.text

    return {
        "event_id": event_id,
        "level": LEVEL_MAP.get(level, "info"),
        "provider": provider,
        "computer": computer,
        "time_created": time_created,
        "data": data,
        "raw": xml_str,
    }


def _poll_initial(channel, limit):
    """Grab the most recent `limit` events (newest first) to seed a baseline,
    then bookmark the newest one so subsequent polls go forward from there."""
    flags = win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryReverseDirection
    try:
        query = win32evtlog.EvtQuery(channel, flags)
    except pywintypes.error as e:
        log.warning("EvtQuery (initial) failed for channel %s: %s", channel, e)
        return [], None

    events = []
    try:
        events = win32evtlog.EvtNext(query, limit)
    except pywintypes.error:
        pass

    if not events:
        return [], None

    results = [_render(win32evtlog.EvtRender(ev, win32evtlog.EvtRenderEventXml)) for ev in events]
    newest_handle = events[0]
    new_bookmark_xml = None
    try:
        bm = win32evtlog.EvtCreateBookmark()
        win32evtlog.EvtUpdateBookmark(bm, newest_handle)
        new_bookmark_xml = win32evtlog.EvtRender(bm, win32evtlog.EvtRenderBookmark)
    except Exception as e:
        log.debug("failed to create initial bookmark: %s", e)

    results.reverse()  # chronological order, oldest of the baseline first
    return results, new_bookmark_xml


def poll_channel(channel, bookmark_xml=None, max_events=500, initial_baseline=50):
    """Return (list_of_rendered_events, new_bookmark_xml_or_None).

    On the very first call for a channel (bookmark_xml is None) we only
    grab the most recent `initial_baseline` events instead of replaying the
    whole historical log, then bookmark from there so future polls are
    forward/incremental.
    """
    if not AVAILABLE:
        return [], bookmark_xml

    if bookmark_xml is None:
        return _poll_initial(channel, initial_baseline)

    flags = win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryForwardDirection
    bookmark = None
    try:
        bookmark = win32evtlog.EvtCreateBookmark(bookmark_xml)
    except pywintypes.error:
        bookmark = None

    try:
        query = win32evtlog.EvtQuery(channel, flags)
    except pywintypes.error as e:
        log.warning("EvtQuery failed for channel %s: %s", channel, e)
        return [], bookmark_xml

    if bookmark:
        try:
            win32evtlog.EvtSeek(query, 1, Bookmark=bookmark,
                                 Flags=win32evtlog.EvtSeekRelativeToBookmark)
        except pywintypes.error:
            pass

    results = []
    last_handle = None
    while True:
        try:
            events = win32evtlog.EvtNext(query, 200)
        except pywintypes.error:
            break
        if not events:
            break
        for ev in events:
            try:
                xml_str = win32evtlog.EvtRender(ev, win32evtlog.EvtRenderEventXml)
                results.append(_render(xml_str))
                last_handle = ev
            except Exception as e:
                log.debug("failed to render event: %s", e)
        if len(results) >= max_events:
            break

    new_bookmark_xml = bookmark_xml
    if last_handle is not None:
        try:
            bm = win32evtlog.EvtCreateBookmark()
            win32evtlog.EvtUpdateBookmark(bm, last_handle)
            new_bookmark_xml = win32evtlog.EvtRender(bm, win32evtlog.EvtRenderBookmark)
        except Exception as e:
            log.debug("failed to update bookmark: %s", e)

    return results, new_bookmark_xml
