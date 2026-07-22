"""System tray icon for Zenith.

Lets the app run without a visible console window: right-click the tray
icon to open the dashboard or exit. Blocks the calling thread with the
tray's message loop, so call this from your main thread and run everything
else (web server, collectors) on background threads.
"""
import logging
import webbrowser

from PIL import Image, ImageDraw
import pystray

log = logging.getLogger("zenith.tray")


def _make_icon_image():
    size = 64
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    # Simple shield glyph so the app is recognizable in the tray/taskbar.
    d.polygon(
        [(32, 3), (59, 14), (59, 33), (32, 61), (5, 33), (5, 14)],
        fill=(18, 74, 128, 255),
        outline=(219, 227, 240, 255),
    )
    d.polygon(
        [(32, 15), (49, 21), (32, 47), (15, 21)],
        fill=(77, 163, 255, 255),
    )
    return img


def run(app_name, dashboard_url, stop_event):
    """Blocks the calling thread running the tray icon's message loop."""
    icon_image = _make_icon_image()

    def on_open(icon, item):
        webbrowser.open(dashboard_url)

    def on_exit(icon, item):
        log.info("exit requested from tray icon")
        stop_event.set()
        icon.stop()

    menu = pystray.Menu(
        pystray.MenuItem("Open Dashboard", on_open, default=True),
        pystray.MenuItem("Exit", on_exit),
    )
    icon = pystray.Icon(app_name.lower(), icon_image, f"{app_name} SIEM", menu)
    icon.run()
