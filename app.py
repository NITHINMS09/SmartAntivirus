from flask import Flask, render_template, jsonify
import psutil, threading, time, os

app = Flask(__name__)

cpu_history = []
cpu_lock = threading.Lock()
network_lock = threading.Lock()

network_state = {
    "interface": "N/A",
    "download_mbps": 0.0,
    "upload_mbps": 0.0,
    "connected": False,
}


def _safe_int(value, default=0):
    try:
        return int(value)
    except (TypeError, ValueError):
        return int(default)


def _safe_float(value, default=0.0, digits=2):
    try:
        return float(round(float(value), digits))
    except (TypeError, ValueError):
        return float(default)


def monitor_cpu():
    while True:
        cpu = psutil.cpu_percent(interval=1)

        with cpu_lock:
            cpu_history.append(round(cpu, 2))
            if len(cpu_history) > 20:
                cpu_history.pop(0)


def find_wifi_interface():
    interfaces = psutil.net_if_stats()
    for name, stats in interfaces.items():
        lowered = name.lower()
        if not stats.isup:
            continue
        if "wi-fi" in lowered or "wifi" in lowered or "wlan" in lowered or "wireless" in lowered:
            return name
    return None


def monitor_network():
    prev_sent = None
    prev_recv = None
    prev_time = None

    while True:
        now = time.time()
        wifi_name = find_wifi_interface()
        pernic = psutil.net_io_counters(pernic=True)

        if wifi_name and wifi_name in pernic:
            counters = pernic[wifi_name]
            if prev_time is not None:
                elapsed = now - prev_time
                if elapsed > 0:
                    download_mbps = ((counters.bytes_recv - prev_recv) * 8) / (elapsed * 1_000_000)
                    upload_mbps = ((counters.bytes_sent - prev_sent) * 8) / (elapsed * 1_000_000)
                else:
                    download_mbps = 0.0
                    upload_mbps = 0.0
            else:
                download_mbps = 0.0
                upload_mbps = 0.0

            with network_lock:
                network_state["interface"] = wifi_name
                network_state["download_mbps"] = round(max(download_mbps, 0.0), 2)
                network_state["upload_mbps"] = round(max(upload_mbps, 0.0), 2)
                network_state["connected"] = True

            prev_sent = counters.bytes_sent
            prev_recv = counters.bytes_recv
            prev_time = now
        else:
            with network_lock:
                network_state["interface"] = "Not Connected"
                network_state["download_mbps"] = 0.0
                network_state["upload_mbps"] = 0.0
                network_state["connected"] = False

            prev_sent = None
            prev_recv = None
            prev_time = None

        time.sleep(1)


def get_uptime_hours():
    uptime_seconds = time.time() - psutil.boot_time()
    return round(uptime_seconds / 3600, 2)

def bytes_to_gb(value):
    return value / (1024 ** 3)


def format_uptime():
    uptime_seconds = int(time.time() - psutil.boot_time())
    days = uptime_seconds // 86400
    hours = (uptime_seconds % 86400) // 3600
    minutes = (uptime_seconds % 3600) // 60
    return f"{days}d {hours}h {minutes}m"


def f2(value):
    return f"{float(value):.2f}"


cpu_thread = threading.Thread(target=monitor_cpu, daemon=True)
network_thread = threading.Thread(target=monitor_network, daemon=True)
cpu_thread.start()
network_thread.start()


def analyze_processes():
    processes = []

    for proc in psutil.process_iter(['pid', 'name', 'status']):
        try:
            cpu = proc.cpu_percent(interval=0.1)
            status = proc.info.get("status", "unknown")
            memory_percent = proc.memory_percent()
            memory_mb = proc.memory_info().rss / (1024 ** 2)

            if cpu > 50:
                risk = "HIGH"
            elif cpu > 20:
                risk = "MEDIUM"
            else:
                risk = "LOW"

            processes.append({
                "pid": proc.pid,
                "name": proc.name(),
                "cpu": round(cpu, 2),
                "memory_percent": round(memory_percent, 2),
                "memory_mb": round(memory_mb, 2),
                "status": status,
                "risk": risk,
            })

        except Exception:
            pass

    processes.sort(key=lambda p: p["cpu"], reverse=True)
    return processes
process_list = []

for p in psutil.process_iter(['pid', 'name', 'cpu_percent', 'memory_info', 'memory_percent', 'status']):
    try:
        process_list.append({
            "pid": int(p.info['pid']),
            "name": str(p.info['name']),
            "cpu": float(p.info['cpu_percent']),
            "memory_mb": float(round(p.info['memory_info'].rss / (1024*1024), 2)),
            "memory_percent": float(p.info['memory_percent']),
            "status": str(p.info['status']),
            "risk": "⚠️" if p.info['cpu_percent'] > 80 else "Safe"
        })
    except:
        pass


def get_system_stats():
    import psutil, time

    # CPU
    cpu_percent = float(psutil.cpu_percent(interval=1))
    cpu_freq = psutil.cpu_freq()
    cpu_frequency_ghz = float(round(cpu_freq.current / 1000, 2)) if cpu_freq else 0.0

    # Cores
    cpu_cores_physical = int(psutil.cpu_count(logical=False))
    cpu_cores_logical = int(psutil.cpu_count(logical=True))

    # Memory
    mem = psutil.virtual_memory()
    memory_used_gb = float(round(mem.used / (1024**3), 2))
    memory_total_gb = float(round(mem.total / (1024**3), 2))
    memory_percent = float(mem.percent)

    # Disk
    disk = psutil.disk_usage('/')
    disk_used_gb = float(round(disk.used / (1024**3), 2))
    disk_total_gb = float(round(disk.total / (1024**3), 2))
    disk_percent = float(disk.percent)

    # Processes count (NUMBER)
    processes = int(len(psutil.pids()))

    # Background programs list
    background_programs = []
    for p in psutil.process_iter(['name']):
        try:
            if p.info['name']:
                background_programs.append(str(p.info['name']))
        except:
            pass

    # Threats list
    threats = []
    for p in psutil.process_iter(['name']):
        name = p.info['name']
        if name and "hack" in name.lower():
            threats.append(str(name))

    # Uptime
    boot_time = psutil.boot_time()
    uptime_seconds = time.time() - boot_time
    uptime_hours = _safe_float(uptime_seconds / 3600)
    uptime_minutes = _safe_int(uptime_seconds // 60)

    # Live network metrics from monitor thread
    with network_lock:
        wifi_download_mbps = _safe_float(network_state.get("download_mbps", 0.0))
        wifi_upload_mbps = _safe_float(network_state.get("upload_mbps", 0.0))
        internet_total_mbps = _safe_float(wifi_download_mbps + wifi_upload_mbps)
        wifi_interface = str(network_state.get("interface", "Not Connected"))
        wifi_connected = bool(network_state.get("connected", False))

    threat_count = _safe_int(len(threats))
    threat_level_percent = _safe_int(min(threat_count * 25, 100))

    return {
        "cpu_percent": _safe_float(cpu_percent),
        "cpu_frequency_ghz": _safe_float(cpu_frequency_ghz),
        "cpu_cores_physical": _safe_int(cpu_cores_physical),
        "cpu_cores_logical": _safe_int(cpu_cores_logical),

        "memory_used_gb": _safe_float(memory_used_gb),
        "memory_total_gb": _safe_float(memory_total_gb),
        "memory_percent": _safe_float(memory_percent),

        "disk_used_gb": _safe_float(disk_used_gb),
        "disk_total_gb": _safe_float(disk_total_gb),
        "disk_percent": _safe_float(disk_percent),

        "processes": _safe_int(processes),
        "background_programs": background_programs,
        "background_programs_count": _safe_int(len(background_programs)),
        "threats": threats,
        "threat_count": threat_count,
        "threat_level_percent": threat_level_percent,

        "wifi_download_mbps": wifi_download_mbps,
        "wifi_upload_mbps": wifi_upload_mbps,
        "internet_total_mbps": internet_total_mbps,
        "wifi_interface": wifi_interface,
        "wifi_connected": wifi_connected,

        "uptime_hours": uptime_hours,
        "uptime_minutes": uptime_minutes,

        "app_status": "Running"
    }


def build_dashboard_data():
    stats = get_system_stats()
    processes = analyze_processes()
    return stats, processes


@app.route('/')
def dashboard():
    stats, processes = build_dashboard_data()

    return render_template(
        "dashboard.html",
        processes=processes,
        stats=stats,
    )


@app.route('/cpu')
def cpu():
    with cpu_lock:
        return jsonify(cpu_history)


@app.route('/stats')
def stats_api():
    stats, _ = build_dashboard_data()
    return jsonify(stats)


@app.route('/processes')
def processes_api():
    _, processes = build_dashboard_data()
    return jsonify(processes[:40])


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
