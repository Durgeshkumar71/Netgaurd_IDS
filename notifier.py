"""
NetGuard IDS — Desktop Notification Module
============================================
Cross-platform popup alerts when suspicious activity is detected.

Supported platforms:
    Windows  — win10toast  (toast notifications in action center)
    Linux    — notify2 / libnotify
    macOS    — osascript  (built-in, no install needed)

Install:
    pip install plyer win10toast notify2   (install all, code picks the right one)

Usage (standalone test):
    python notifier.py

Usage (from sniffer.py):
    from notifier import alert_popup, test_notifications
    alert_popup("dos", "192.168.1.105", 0.94)
"""

import os
import sys
import platform
import subprocess
import threading
import time

# ── Detect OS ────────────────────────────────────────────────────
OS = platform.system()   # "Windows" | "Linux" | "Darwin"

# ── Try importing notification backends ──────────────────────────
BACKEND = None

if OS == "Windows":
    try:
        from win10toast import ToastNotifier
        _toaster = ToastNotifier()
        BACKEND  = "win10toast"
    except ImportError:
        pass

    if not BACKEND:
        try:
            from plyer import notification as _plyer_notif
            BACKEND = "plyer"
        except ImportError:
            pass

elif OS == "Darwin":
    # macOS — osascript is always available, no install needed
    BACKEND = "osascript"

elif OS == "Linux":
    try:
        import notify2
        notify2.init("NetGuard IDS")
        BACKEND = "notify2"
    except ImportError:
        pass

    if not BACKEND:
        try:
            from plyer import notification as _plyer_notif
            BACKEND = "plyer"
        except ImportError:
            pass

    if not BACKEND:
        # fallback: check if notify-send binary exists
        result = subprocess.run(
            ["which", "notify-send"],
            capture_output=True, text=True
        )
        if result.returncode == 0:
            BACKEND = "notify-send"

if not BACKEND:
    print("[!] No notification backend found.")
    print("    Install one of:")
    if OS == "Windows":
        print("      pip install win10toast")
    elif OS == "Linux":
        print("      pip install notify2")
        print("      sudo apt install libnotify-bin")
    print("      pip install plyer   (works on all platforms)")


# ─────────────────────────────────────────────────────────────────
#  ALERT CONTENT
# ─────────────────────────────────────────────────────────────────
ATTACK_INFO = {
    "dos": {
        "title"  : "DoS Attack Detected",
        "emoji"  : "🔴",
        "detail" : "Denial of Service — your system may become unreachable.",
        "urgent" : True,
    },
    "probe": {
        "title"  : "Network Scan Detected",
        "emoji"  : "🟡",
        "detail" : "An attacker is probing your open ports.",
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
        "detail" : "User-to-Root attack — possible full system takeover.",
        "urgent" : True,
    },
}

# Notification cooldown: same attack type won't spam every 2 seconds
_last_notified: dict = {}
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
    if attack_type == "normal":
        return   # never popup for normal traffic

    # Cooldown check — avoid spamming
    now = time.time()
    last = _last_notified.get(attack_type, 0)
    if now - last < COOLDOWN_SECONDS:
        return
    _last_notified[attack_type] = now

    info = ATTACK_INFO.get(attack_type, {
        "title"  : "Suspicious Activity",
        "emoji"  : "⚠",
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

    # Also print to terminal
    print(f"\n  {info['emoji']}  ALERT — {info['title']}")
    print(f"     {src_ip}  |  {attack_type.upper()}  |  {confidence:.0%} confidence")


# ─────────────────────────────────────────────────────────────────
#  BACKEND DISPATCHER
# ─────────────────────────────────────────────────────────────────
def _send(title: str, message: str, duration: int = 10):
    """Internal — dispatch to whichever backend is available."""
    try:
        if BACKEND == "win10toast":
            _toaster.show_toast(
                title,
                message,
                icon_path = None,
                duration  = duration,
                threaded  = True,
            )

        elif BACKEND == "plyer":
            _plyer_notif.notify(
                title    = title,
                message  = message,
                app_name = "NetGuard IDS",
                timeout  = duration,
            )

        elif BACKEND == "osascript":
            # macOS — escape quotes in message for shell safety
            safe_msg   = message.replace('"', '\\"').replace('\n', '\\n')
            safe_title = title.replace('"', '\\"')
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
            # Last resort: print to terminal only
            print(f"\n[ALERT] {title}\n{message}\n")

    except Exception as e:
        # Never crash the sniffer because of a notification failure
        print(f"[!] Notification failed ({BACKEND}): {e}")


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

    if not BACKEND:
        print("\n[!] No backend available. Install one and re-run.")
        return

    test_cases = [
        ("dos",   "192.168.1.105", 0.97, 80),
        ("probe", "10.0.0.42",     0.84, 22),
        ("r2l",   "172.16.0.8",    0.91, 23),
        ("u2r",   "192.168.0.3",   0.99, 0),
    ]

    print(f"\n  Sending {len(test_cases)} test notifications ...\n")
    for attack, ip, conf, port in test_cases:
        print(f"  → {attack.upper():6s}  from {ip}  ({conf:.0%})")
        alert_popup(attack, ip, conf, port)
        time.sleep(COOLDOWN_SECONDS + 0.5)   # wait past cooldown

    print("\n  Done! Check your notification area / action center.")


if __name__ == "__main__":
    test_notifications()
