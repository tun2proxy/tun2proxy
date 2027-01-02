"""Performance comparison of tun2proxy, tun2socks and hev-socks5-tunnel.

This script is meant to run inside the `tests` container of tests/compose.performance.yaml. It
downloads large files from nginx and uploads them through each of the tools, which all use the
same SOCKS5 proxy, and reports the throughput as well as the CPU and memory usage of the tool. The
transfers are repeated without any of the tools, with curl connecting to the proxy itself, to show
the throughput that the environment permits.
"""
import contextlib
import itertools
import os
import statistics
import subprocess
import tempfile
import time
from typing import NamedTuple, Optional

from tests import get_tool_path, github_step_summary_path, run_script, stop

PROXY_ADDRESS = os.environ['PROXY_ADDRESS']
PROXY_PORT = os.environ['PROXY_PORT']
PROXY_URL = 'socks5://%s:%s' % (PROXY_ADDRESS, PROXY_PORT)
WEB_SERVER = os.environ['WEB_SERVER']
FILE_SIZE = os.environ['FILE_SIZE']

ROUNDS = 3
# Directions and numbers of files to transfer at the same time. The web server provides 1.bin to
# 4.bin for download.
SCENARIOS = list(itertools.product(['download', 'upload'], [1, 4]))

# The default MTU differs between the tools and has a large influence on the throughput, so use
# the same one for all of them. Apart from the log level, all other settings are left at their
# defaults. Notably, this means that tun2proxy and hev-socks5-tunnel, unlike tun2socks, exchange
# segments larger than the MTU with the kernel.
MTU = 1500
TUN = 'tun0'

HEV_SOCKS5_TUNNEL_CONFIG = '''
tunnel:
  name: %s
  mtu: %d
socks5:
  address: %s
  port: %s
misc:
  log-level: warn
''' % (TUN, MTU, PROXY_ADDRESS, PROXY_PORT)

NO_TUNNEL = 'No tunnel (proxy only)'


class Tool(NamedTuple):
    command: list
    device_options: str = ''  # Further arguments of `ip tuntap add` for the TUN device


class Measurement(NamedTuple):
    throughput: float  # Gbit/s
    cpu: Optional[float] = None  # Percentage of one core
    memory: Optional[float] = None  # MiB

    def __str__(self):
        text = '%.2f Gbit/s' % self.throughput
        if self.cpu is not None:
            text += ', %.0f%% CPU, %.1f MiB' % (self.cpu, self.memory)
        return text


def start_curl(path, *options):
    return subprocess.Popen(
        ['curl', '--silent', '--show-error', '--fail', '--output', '/dev/null', *options,
         'http://%s/%s' % (WEB_SERVER, path)], stdout=subprocess.PIPE, text=True)


def transfer(direction, file_count, upload_file, *curl_options):
    """Transfer files at the same time and return the number of bytes and the duration in seconds."""
    options = ['--write-out', '%%{size_%s}' % direction, *curl_options]
    path = '%d.bin'
    if direction == 'upload':
        options += ['--upload-file', upload_file]
        path = 'upload/%d.bin'
    start = time.monotonic()
    transfers = [start_curl(path % i, *options) for i in range(1, file_count + 1)]
    sizes = [p.communicate()[0] for p in transfers]
    duration = time.monotonic() - start
    # curl also fails if it has transferred less than the whole file.
    for p in transfers:
        if p.returncode != 0:
            raise subprocess.CalledProcessError(p.returncode, p.args)
    return sum(map(int, sizes)), duration


def cpu_time(pid):
    """Return the CPU time in seconds that all threads of a process have consumed."""
    # This is the clock ID that clock_getcpuclockid(3) returns, which Python does not provide.
    return time.clock_gettime(~pid << 3 | 2)


def peak_memory(pid):
    """Return the peak resident set size of a process in MiB."""
    with open('/proc/%d/status' % pid, encoding='utf-8') as f:
        return next(int(line.split()[1]) for line in f if line.startswith('VmHWM:')) / 1024


@contextlib.contextmanager
def tunnel(tool):
    """Route the traffic to the web server through a TUN device that is served by the given tool."""
    run_script('''
        ip tuntap add name {tun} mode tun {options}
        ip address add 198.18.0.1/15 dev {tun}
        ip link set {tun} mtu {mtu} up
        ip route add {web_server} dev {tun}
    '''.format(tun=TUN, options=tool.device_options, mtu=MTU, web_server=WEB_SERVER))
    try:
        p = subprocess.Popen(tool.command)
        try:
            wait_until_ready(p)
            yield p.pid
        finally:
            stop(p)
    finally:
        run_script('ip link del %s' % TUN)


def wait_until_ready(proc, timeout=10.0):
    """Wait until the web server is reachable through the tunnel."""
    deadline = time.monotonic() + timeout
    while True:
        assert proc.poll() is None, '%s exited with code %s' % (proc.args[0], proc.returncode)
        # Failures are expected until the tool is ready.
        curl = start_curl('', '--max-time', '1', '--no-show-error')
        curl.communicate()
        if curl.returncode == 0:
            return
        assert time.monotonic() < deadline, '%s does not forward connections' % proc.args[0]
        time.sleep(0.1)


def measure_tool(tool, *transfer_args):
    # Start the tool anew for each measurement, as its peak memory usage would otherwise include
    # that of the previous ones.
    with tunnel(tool) as pid:
        cpu_start = cpu_time(pid)
        size, duration = transfer(*transfer_args)
        cpu = cpu_time(pid) - cpu_start
        return Measurement(size * 8 / duration / 1e9, cpu / duration * 100, peak_memory(pid))


def measure_without_tunnel(*transfer_args):
    size, duration = transfer(*transfer_args, '--socks5', '%s:%s' % (PROXY_ADDRESS, PROXY_PORT))
    return Measurement(size * 8 / duration / 1e9)


def measure():
    """Return the measurements of all rounds by tool and scenario."""
    with tempfile.TemporaryDirectory() as tmp:
        config = os.path.join(tmp, 'hev-socks5-tunnel.yml')
        with open(config, 'w', encoding='utf-8') as f:
            f.write(HEV_SOCKS5_TUNNEL_CONFIG)
        upload_file = os.path.join(tmp, 'upload.bin')
        subprocess.run(['truncate', '-s', FILE_SIZE, upload_file], check=True)

        tools = {
            # By default, tun2proxy uses several queues if there are enough CPUs. But if the device exists
            # already, it has to be made for that. With such a device, the others do not start.
            'tun2proxy': Tool([get_tool_path(), '--proxy', PROXY_URL, '--tun', TUN, '--mtu', str(MTU),
                               '--verbosity', 'warn'], 'multi_queue'),
            'tun2socks': Tool(['tun2socks', '--proxy', PROXY_URL, '--device', TUN, '--mtu', str(MTU),
                               '--loglevel', 'warn']),
            'hev-socks5-tunnel': Tool(['hev-socks5-tunnel', config]),
            NO_TUNNEL: None,
        }
        results = {name: {scenario: [] for scenario in SCENARIOS} for name in tools}
        # Alternate between the tools, so that a temporary slowdown of the machine does not only
        # affect one of them.
        for _, scenario, (name, tool) in itertools.product(range(ROUNDS), SCENARIOS, tools.items()):
            if tool is None:
                result = measure_without_tunnel(*scenario, upload_file)
            else:
                result = measure_tool(tool, *scenario, upload_file)
            print('%s, %s of %d file(s): %s' % (name, *scenario, result))
            results[name][scenario].append(result)
    return results


def format_table(results, metric, number_format):
    """Format the medians of a metric as a Markdown table."""
    lines = [
        '| Tool | %s |' % ' | '.join('%s, %d file%s' % (direction.capitalize(), n, '' if n == 1 else 's in parallel')
                                    for direction, n in SCENARIOS),
        '| --- |%s' % (' ---: |' * len(SCENARIOS)),
    ]
    for name, by_scenario in results.items():
        values = [[getattr(m, metric) for m in by_scenario[scenario]] for scenario in SCENARIOS]
        # The CPU and memory usage only exist for the tools.
        if None not in values[0]:
            lines.append('| %s | %s |' % (name, ' | '.join(number_format % statistics.median(v) for v in values)))
    return '\n'.join(lines)


def format_results(results):
    return '\n\n'.join([
        '### Performance tests',
        'Median of %d rounds with files of %s and an MTU of %d.' % (ROUNDS, FILE_SIZE, MTU),
        '#### Throughput in Gbit/s',
        format_table(results, 'throughput', '%.2f'),
        '#### CPU usage in % of one core',
        format_table(results, 'cpu', '%.0f'),
        '#### Peak memory usage in MiB',
        format_table(results, 'memory', '%.1f'),
    ]) + '\n\n'


if __name__ == '__main__':
    summary = format_results(measure())
    print('\n' + summary)
    path = github_step_summary_path()
    if path is not None:
        with open(path, 'a', encoding='utf-8') as f:
            f.write(summary)
