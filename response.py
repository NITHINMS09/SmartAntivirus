import os
import signal

def kill_process(pid):
    try:
        os.kill(pid, signal.SIGTERM)
        return f"Process {pid} killed"
    except Exception as e:
        return str(e)