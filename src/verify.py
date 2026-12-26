import ctypes
import time
from ctypes import wintypes

u = ctypes.windll.user32
EnumProc = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)


def cls(h):
    b = ctypes.create_unicode_buffer(256)
    u.GetClassNameW(h, b, 256)
    return b.value


def wtext(h):
    b = ctypes.create_unicode_buffer(2048)
    u.SendMessageW(h, 0x000D, 2048, b)
    return b.value


def rect(h):
    r = wintypes.RECT()
    u.GetWindowRect(h, ctypes.byref(r))
    return (r.left, r.top, r.right - r.left, r.bottom - r.top)


found = []


def cb(h, l):
    if cls(h) == "DiskCleanerClass":
        found.append(h)
    return True


u.EnumWindows(EnumProc(cb), 0)
print("Top-level:", [(h, bool(u.IsWindowVisible(h)), rect(h)) for h in found])
if not found:
    raise SystemExit(1)

hwnd = found[0]
for _ in range(20):
    lv = u.GetDlgItem(hwnd, 2001)
    rows = u.SendMessageW(lv, 0x1004, 0, 0)  # LVM_GETITEMCOUNT
    summary = wtext(u.GetDlgItem(hwnd, 2008))
    if rows > 0 and "共" in summary:
        break
    time.sleep(0.5)

print("ListView rows:", rows)
print("Summary:", summary)
print("Mode:", wtext(u.GetDlgItem(hwnd, 2011)))
print("Log:", wtext(u.GetDlgItem(hwnd, 2009))[-800:])
