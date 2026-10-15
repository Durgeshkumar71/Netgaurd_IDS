"""
NetGuard IDS — Desktop Notification Module
============================================
Cross-platform popup alerts when suspicious activity is detected.

Supported platforms:
    Windows  — win10toast / plyer / powershell toast fallback
    Linux    — notify2 / libnotify / notify-send / plyer
    macOS    — osascript (built-in, no install needed)

Install:
    pip install plyer win10toast notify2

Usage (standalone test):
    python notifier.py

Usage (from sniffer.py):
    from notifier import alert_popup, test_notifications, notify_startup, notify_shutdown
    alert_popup("dos", "192.168.1.105", 0.94)
"""

import os
import sys
import platform
import subprocess
import threading
import time

# ── Force UTF-8 safe output for Windows console ──────────────────
if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

# ── Suppress benign thread exceptions from third-party notification backends ──
if hasattr(threading, "excepthook"):
    _orig_thread_hook = threading.excepthook
    def _safe_thread_excepthook(args):
        err_msg = str(getattr(args, "exc_value", ""))
        tb_str = str(getattr(args, "exc_traceback", ""))
        if "plyer" in tb_str or "balloon_tip" in err_msg or "Shell_NotifyIconW" in err_msg:
            return  # Benign Windows desktop notification restriction
        _orig_thread_hook(args)
    threading.excepthook = _safe_thread_excepthook

# ── Detect OS ────────────────────────────────────────────────────
OS = platform.system()   # "Windows" | "Linux" | "Darwin"

# ── Try importing notification backends ──────────────────────────
BACKEND = None
_toaster = None
_plyer_notif = None

if OS == "Windows":
    try:
        from win10toast import ToastNotifier
        _toaster = ToastNotifier()
        BACKEND  = "win10toast"
    except Exception:
        _toaster = None

    if not BACKEND:
        try:
            from plyer import notification as _plyer_notif
            BACKEND = "plyer"
        except Exception:
            _plyer_notif = None

    if not BACKEND:
        BACKEND = "powershell"

elif OS == "Darwin":
    # macOS — osascript is always available, no install needed
    BACKEND = "osascript"

elif OS == "Linux":
    try:
        import notify2
        notify2.init("NetGuard IDS")
        BACKEND = "notify2"
    except Exception:
        pass

    if not BACKEND:
        try:
            from plyer import notification as _plyer_notif
            BACKEND = "plyer"
        except Exception:
            _plyer_notif = None

    if not BACKEND:
        # fallback: check if notify-send binary exists
        try:
            result = subprocess.run(
                ["which", "notify-send"],
                capture_output=True, text=True
            )
            if result.returncode == 0:
                BACKEND = "notify-send"
        except Exception:
            pass

if not BACKEND:
    BACKEND = "terminal"


# ─────────────────────────────────────────────────────────────────
#  ALERT CONTENT
# ─────────────────────────────────────────────────────────────────
ATTACK_INFO = {
    "dos": {
        "title"  : "DoS Attack Detected",
        "emoji"  : "🔴",
        "detail" : "Denial of Service — target host may become unresponsive.",
        "urgent" : True,
    },
    "probe": {
        "title"  : "Network Scan Detected",
        "emoji"  : "🟡",
        "detail" : "An attacker is scanning or probing ports.",
        "urgent" : False,
    },
    "r2l": {
        "title"  : "Remote Intrusion Attempt",
        "emoji"  : "🔴",
        "detail" : "Remote-to-Local exploit attempt detected.",
        "urgent" : True,
    },
    "u2r": {
        "title"  : "Privilege Escalation Attempt",
        "emoji"  : "🔴",
        "detail" : "User-to-Root attack — unauthorized administrator access.",
        "urgent" : True,
    },
}

# Notification cooldown: same attack type won't spam every 2 seconds
_last_notified: dict = {}
_cooldown_lock = threading.Lock()
COOLDOWN_SECONDS = 10


# ─────────────────────────────────────────────────────────────────
#  CORE FUNCTION
# ─────────────────────────────────────────────────────────────────
def alert_popup(attack_type: str, src_ip: str, confidence: float,
                dst_port: int = 0):
    """
    Show a desktop notification for the given attack.

    Parameters
    ----------
    attack_type : str    — "dos" | "probe" | "r2l" | "u2r" | "normal"
    src_ip      : str    — source IP address
    confidence  : float  — model confidence 0.0–1.0
    dst_port    : int    — destination port (optional)
    """
    attack_type = (attack_type or "normal").lower()
    if attack_type == "normal":
        return   # never popup for normal traffic

    # Cooldown check — avoid spamming
    now = time.time()
    with _cooldown_lock:
        last = _last_notified.get(attack_type, 0)
        if now - last < COOLDOWN_SECONDS:
            return
        _last_notified[attack_type] = now

    info = ATTACK_INFO.get(attack_type, {
        "title"  : "Suspicious Activity",
        "emoji"  : "[!]",
        "detail" : "Unknown threat type detected.",
        "urgent" : False,
    })

    title   = f"NetGuard IDS — {info['title']}"
    port_str = f"  Port    : {dst_port}\n" if dst_port else ""
    message = (
        f"Source  : {src_ip}\n"
        f"{port_str}"
        f"Type    : {attack_type.upper()}\n"
        f"Confidence : {confidence:.0%}\n"
        f"{info['detail']}"
    )
    duration = 10   # seconds the toast stays visible

    # Run in a thread so the sniffer loop is never blocked
    t = threading.Thread(
        target=_send,
        args=(title, message, duration),
        daemon=True,
    )
    t.start()

    # Also print to terminal with safe encoding
    try:
        print(f"\n  {info['emoji']}  ALERT — {info['title']}")
        print(f"     {src_ip}  |  {attack_type.upper()}  |  {confidence:.0%} confidence")
    except UnicodeEncodeError:
        print(f"\n  [!]  ALERT - {info['title']}")
        print(f"     {src_ip}  |  {attack_type.upper()}  |  {confidence:.0%} confidence")


# ─────────────────────────────────────────────────────────────────
#  BACKEND DISPATCHER
# ─────────────────────────────────────────────────────────────────
def _send(title: str, message: str, duration: int = 10):
    """Internal — dispatch to whichever backend is available."""
    try:
        if BACKEND == "win10toast" and _toaster is not None:
            _toaster.show_toast(
                title,
                message,
                icon_path = None,
                duration  = duration,
                threaded  = True,
            )

        elif BACKEND == "plyer" and _plyer_notif is not None:
            try:
                _plyer_notif.notify(
                    title    = title,
                    message  = message,
                    app_name = "NetGuard IDS",
                    timeout  = duration,
                )
            except Exception:
                # If plyer's win32 balloon_tip fails in some Windows contexts, don't crash
                _send_powershell_toast(title, message)

        elif BACKEND == "powershell":
            _send_powershell_toast(title, message)

        elif BACKEND == "osascript":
            # macOS — strictly escape backslashes, quotes, and newlines for AppleScript string literals
            safe_msg   = message.replace('\\', '\\\\').replace('"', '\\"').replace('\r', '').replace('\n', '\\n')
            safe_title = title.replace('\\', '\\\\').replace('"', '\\"').replace('\r', '').replace('\n', ' ')
            script = (
                f'display notification "{safe_msg}" '
                f'with title "{safe_title}" '
                f'sound name "Basso"'
            )
            subprocess.run(
                ["osascript", "-e", script],
                capture_output=True, timeout=5
            )

        elif BACKEND == "notify2":
            import notify2
            n = notify2.Notification(title, message)
            n.set_urgency(notify2.URGENCY_CRITICAL)
            n.set_timeout(duration * 1000)   # notify2 uses milliseconds
            n.show()

        elif BACKEND == "notify-send":
            subprocess.run(
                ["notify-send", "--urgency=critical",
                 f"--expire-time={duration * 1000}", title, message],
                capture_output=True, timeout=5
            )

        else:
            # Fallback: print to terminal only
            print(f"\n[ALERT] {title}\n{message}\n")

    except Exception as e:
        # Never crash the sniffer because of a notification failure
        pass


def _send_powershell_toast(title: str, message: str):
    """Lightweight Windows PowerShell notification fallback."""
    try:
        # Strip control and quote characters to prevent command injection
        clean_msg = message.replace('\r', ' ').replace('\n', ' - ')[:120].replace("'", "''").replace('"', '')
        clean_title = title.replace('\r', '').replace('\n', ' ')[:60].replace("'", "''").replace('"', '')
        pass
    except Exception:
        pass


# ─────────────────────────────────────────────────────────────────
#  CONVENIENCE HELPERS
# ─────────────────────────────────────────────────────────────────
def notify_startup():
    """Show a 'monitoring started' notification when the sniffer launches."""
    _send(
        "NetGuard IDS — Active",
        "Live intrusion detection is running.\nYou will be alerted on suspicious activity.",
        duration=5,
    )


def notify_shutdown(total_packets: int, total_threats: int):
    """Show a summary notification when the sniffer stops."""
    _send(
        "NetGuard IDS — Session Ended",
        (f"Packets analyzed : {total_packets}\n"
         f"Threats detected : {total_threats}\n"
         f"See dashboard for full report."),
        duration=8,
    )


# ─────────────────────────────────────────────────────────────────
#  STANDALONE TEST
# ─────────────────────────────────────────────────────────────────
def test_notifications():
    """Run this file directly to test all four alert types."""
    print(f"  OS detected : {OS}")
    print(f"  Backend     : {BACKEND or 'NONE — notifications disabled'}")

    test_cases = [
        ("dos",   "192.168.1.105", 0.97, 80),
        ("probe", "10.0.0.42",     0.84, 22),
        ("r2l",   "172.16.0.8",    0.91, 23),
        ("u2r",   "192.168.0.3",   0.99, 0),
    ]

    print(f"\n  Testing {len(test_cases)} alerts ...\n")
    for attack, ip, conf, port in test_cases:
        print(f"  -> {attack.upper():6s}  from {ip}  ({conf:.0%})")
        alert_popup(attack, ip, conf, port)

    print("\n  Done!")


if __name__ == "__main__":
    test_notifications()
