# Daemon Swarm

See the processes running on your computer, which ones started each other, and which ones communicate. Daemon Swarm runs from one Python file and opens an interactive map in your browser.

| [Process tree](preview.png) | [Channels](preview-channels.png) |
| --- | --- |
| [![Process families linked by parent and sibling relationships](preview.png)](preview.png) | [![App windows, TCP connections, pipes, and shared memory](preview-channels.png)](preview-channels.png) |
| **[Traffic](preview-traffic.png)** | **[All](preview-all.png)** |
| [![Transfer arrows and apps that recently received input](preview-traffic.png)](preview-traffic.png) | [![Process families, channels, and traffic together](preview-all.png)](preview-all.png) |

*The same 320 simulated processes in all four views. Select any preview to see it at full size.*

## Run it

Download [daemon-swarm.py](daemon-swarm.py) and run it with Python 3.9 or newer. No third-party Python packages are required.

**Windows**

```powershell
py daemon-swarm.py
```

**macOS and Linux**

```sh
python3 daemon-swarm.py
```

If you use [uv](https://docs.astral.sh/uv/), `uv run --no-project daemon-swarm.py` also works.

The browser opens automatically. Use `--no-browser` to print the local URL instead. Background tabs stop refreshing the display while the server keeps collecting history. You can switch tabs, minimize the browser, or reload without losing the session.

Closing the last viewer normally stops the server after a five-second grace period. Navigating away can also close the viewer. If the browser crashes or discards a tab without sending a close notification, the server may stay running. Press Ctrl+C in the terminal to stop it manually.

## Read the map

Each live process has a circle. Its area above a small minimum represents resident memory. A hollow circle means memory usage is unavailable. The outer ring shows CPU use relative to one core. Shared pages can count toward more than one process.

| View | What it shows |
| --- | --- |
| Process tree | Parent and sibling relationships inferred from process snapshots. Colors identify families. |
| Channels | Open connections and shared resources that could carry data. The top row identifies apps with windows. |
| Traffic | Observed transfers and estimates of which foreground apps received input. The arrows show direction. |
| All | Process relationships, channels, and traffic on the same map. |

Search by name or PID, click a process to inspect its neighbors, or click a line for details. Drag to pan and scroll to zoom. Toggle layers to follow one kind of connection. The clustering slider pulls communicating processes closer together.

The display refreshes every five seconds by default. Choose **Live**, **1 min**, **5 min**, or **30 min** to change how much history is shown. Dashed circles represent past processes. **Expand past** separates historical instances grouped by name.

### Reading the Channels view

- **Dashed links** show likely endpoint holders. Linux can distinguish a pipe's write and read ends. macOS pairs reciprocal pipe and Unix socket endpoints. Both systems prefer exclusive holders and collapse inherited copies within a family. Very ambiguous pairings are skipped. Windows can infer a peer when only one of the two original pipe endpoints belongs to an ancestor. These roles describe possible communication. Only Traffic reports observed activity.
- **Gold diamonds** mark shared memory. A hollow diamond groups objects with identical holders and can include smaller sets contained in a single larger group. Select it to see how many objects each process holds. **Expand memory** restores the individual objects. Overlapping groups without a clear parent remain separate.
- **Snapshot timing** varies by platform. After the first pass, Daemon Swarm spreads Linux memory-map reads, macOS descriptor checks and Windows handle snapshots across each sweep. A sweep normally completes about every 16 seconds on Linux and macOS or 20 seconds on Windows. The display refreshes independently. Short-lived channels can disappear between samples.

New processes settle near their parent when space allows. Larger changes to the graph can still rearrange the map.

## Coverage and permissions

Start with ordinary user permissions. Open **Coverage** to see which sources are working on your machine. Short-lived processes and transfers can be missed, and an open channel alone does not establish that data moved.

- **Windows** uses a helper for pipes and shared sections. On 64-bit Windows, `py daemon-swarm.py --admin` requests elevation for the helper to enable additional event tracing, including ALPC. You can decline and keep the standard view.
- **Linux** uses procfs and socket diagnostics. On Sway and Hyprland, Daemon Swarm reads window ownership directly from the compositor socket. These two collectors report window counts only. Input coverage depends on the desktop session.
- **macOS** uses `libproc` for processes and sockets, `sysctl` for byte counters, and Quartz and AppKit for desktop activity. If counters are missing for a visible local connection, Daemon Swarm tries one persistent `nettop` stream. Coverage shows which source is available.

On Linux and macOS, traffic is estimated from changes in receive counters. Both local endpoints must be identifiable. Run with `--check` on either system to test the available collectors.

## Privacy

The server listens on the IPv4 loopback interface. Keep the printed session URL private. The map includes process names, PIDs, resource usage, and local communication metadata. History is held in memory for up to 30 minutes. Daemon Swarm does not record message contents, keystrokes, or window titles. Review screenshots before sharing them.

## License

[MIT](LICENSE). The license is also included in the standalone script.

