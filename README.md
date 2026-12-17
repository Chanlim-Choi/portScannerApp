# Port Scanner (personal iOS build)

A small nmap-inspired port scanner for your own iPhone, with no ads and nothing
to pay for. It comes in four forms:

- **a-Shell menu** (next section): a numbered menu in the free a-Shell app.
  Scans from the phone itself, shows device names, needs no Mac and never
  expires. Start with this one if you have no Mac.
- **iSH menu**: the same menu on top of real nmap, in the free iSH app. Also
  needs no Mac and never expires, but is much slower and shows only the names
  your router knows.
- **Web app**: your Mac runs the scanner and serves a page you open in
  Safari. Nothing to install on the phone and no 7-day re-signing, but scans
  run from the Mac, so they cover the Mac's network.
- **iPhone app**: built in Xcode and signed with a free Apple ID. It scans
  whatever network the phone is on, but must be re-installed every 7 days.

## a-Shell menu (on the iPhone, no Mac needed)

[a-Shell](https://holzschu.github.io/a-Shell_iOS/) is a free, open-source
terminal app for iPhone and iPad with Python built in. `portscan` is one
Python file that adds this menu to it:

```
Port Scanner  192.168.1.0/24
  1  Find devices on my network
  2  Quick scan (top 100 ports)
  3  Standard scan (top 1000)
  4  Full scan (all ports)
  5  Custom ports
  6  Change network
  7  Saved results
  h  Help     q  Quit
Choose:
```

### Install

1. Install **a-Shell mini** from the App Store (about 0.5 GB) and open it
   once. The full **a-Shell** (about 2.3 GB) works the same way.
2. On the iPhone, open
   [github.com/Chanlim-Choi/portScannerApp](https://github.com/Chanlim-Choi/portScannerApp)
   in Safari, scroll to this section and tap the copy button on this line:

   ```
   curl -fsSL --create-dirs -o ~/Documents/bin/portscan https://raw.githubusercontent.com/Chanlim-Choi/portScannerApp/main/a-Shell/portscan.py
   ```

3. Switch to a-Shell, tap and hold, choose Paste, and press Return. It prints
   nothing when it worked.
4. Type `portscan` and press Return. If a-Shell does not know the command,
   type `python3 ~/Documents/bin/portscan` instead.

Run the line in step 2 again to update. To remove it, type
`rm ~/Documents/bin/portscan`. Its settings, device list and saved results
stay; `rm -rf ~/Documents/.portscan ~/Documents/portscan-results` deletes those
too.

### Use

- Choose **1** first. It searches the Wi-Fi the iPhone is on; **6** sets
  another network. The first time, iOS asks whether a-Shell may find devices on
  your local network: tap **Allow**, then press Return. If you tapped Don't
  Allow, turn it on in Settings > Privacy & Security > Local Network > a-Shell
  (or a-Shell mini).
- After the device list, type a device's number to quick-scan it, or use
  **2** to **5** with a number, an address or a name.
- Press **Return** to stop a scan; what it found so far is kept. Do not use
  Ctrl-C in a-Shell: it can leave Python in a bad state until you close and
  reopen the app.
- **7** shows saved results. They are also in the Files app, under On My
  iPhone > a-Shell (or a-Shell mini) > portscan-results.
- Keep a-Shell on screen while it scans: iOS pauses apps in the background.
  The screen does not lock by itself until you quit the menu with **q**.

### Speed

- On your own Wi-Fi it sends up to 15,000 connections a second. All 65,535
  ports of a device whose firewall hides them took about 10 seconds in tests
  (17 minutes before version 1.1), and about a minute when it ignores pings as
  well. These were test networks: real Wi-Fi is slower, and so may an iPhone
  be.
- It watches for lost packets, slows down when the Wi-Fi or the device cannot
  keep up, and repeats the tries made meanwhile. On Wi-Fi that carries only
  2,000 to 5,000 packets a second, a full scan takes 15 seconds to two minutes.
- For that it pings the device and connects again and again to a port that
  answered, up to 20 times a second. Only to ports that expect it, such as a web
  server's: a login such as SSH gets a few connections a scan, as more could
  lock the phone out.
- Some devices give only so many answers a second. The scan then slows down, or
  reports many ports as "no answer" rather than closed. On routers that take
  only a few dozen connections a second, an open port can be among those. To be
  sure about a few ports, scan just them with **5**.
- A sleeping device may answer pings at once but connections only after some
  seconds. If everything seems hidden, scan it once more.
- Addresses outside your Wi-Fi are scanned much more slowly on purpose: about
  20 minutes for all ports, or more when packets get lost. Home routers
  remember every unanswered connection for minutes, and a faster scan could
  fill their memory and cut off everyone's internet. The same goes for devices
  at home that you reach over a VPN.

### Limits

- It makes ordinary TCP connections (nmap's `-sT`), because iOS allows nothing
  else: it finds open, closed and filtered ports, but there is no SYN scan,
  UDP scan or OS detection.
- Devices are found by ping, and by trying a few common ports for those that
  ignore ping. A device that ignores both does not appear.
- Names come from the device itself (Bonjour, asked directly) or from the
  router. Many devices give none, and then only the address is shown.
- **1** searches the 256 addresses around the phone, which is all of a normal
  home network. If your Wi-Fi is larger it says so; to search more, type the
  network in **6** (up to 4,096 addresses, a /20).
- It has been tested on Linux, on a Mac and against stand-in devices, but not
  yet on a real iPhone.

## iSH menu (on the iPhone, no Mac needed)

[iSH](https://apps.apple.com/app/ish-shell/id1436902243) is a free, open-source
app that runs Alpine Linux on the iPhone. `portscan` puts a menu on top of
nmap in it:

```
Port Scanner   network: 192.168.1.0/24
  1  Find devices on my network
  2  Quick scan a device (top 100 ports)
  3  Standard scan (top 1000 ports)
  4  Full scan (all ports, slow)
  5  Custom ports
  6  Change network
  h  Help      q  Quit
Choose:
```

### Install

1. Install iSH from the App Store and open it once.
2. On the iPhone, open
   [github.com/Chanlim-Choi/portScannerApp](https://github.com/Chanlim-Choi/portScannerApp)
   in Safari, scroll to this section and tap the copy button on this line:

   ```
   wget -qO- https://raw.githubusercontent.com/Chanlim-Choi/portScannerApp/main/iSH/install.sh | sh
   ```

3. Switch to iSH, tap and hold, choose Paste, and press Return. It installs
   nmap (a few minutes) and the `portscan` command. If iSH's own package
   server does not answer, it offers to switch to the standard Alpine mirror;
   answer Y.
4. Type `portscan` and press Return.

### Use

- Choose **1** first. The menu works out your network from your router's
  address and asks you to confirm it. The first time, iOS asks whether iSH may
  find devices on your local network: tap **Allow**, then press Return.
- After the device list, type a device's number to quick-scan it, or use
  **2** to **5** with a number, address or name. Open ports are listed with
  their service names; **7** shows saved results.
- Keep iSH on screen while it scans (iOS pauses apps in the background), and
  turn off Auto-Lock for long scans. Ctrl (in iSH's key bar), then C, stops a
  scan.
- `.local` names do not work in iSH; use the device's address.

### Limits

iSH cannot send raw packets, so scans are TCP connect scans (`nmap -sT`):
open, closed and filtered ports are found, but there is no SYN scan, UDP scan
or OS detection. iSH emulates a PC processor in software, so scans are much
slower than on a computer: a quick scan of one device takes seconds to a
minute, all 65,535 ports can take an hour or more.

## Web app (Mac + any phone browser)

A web page cannot scan by itself (browsers block raw connections, ping and
Bonjour), so the Mac does the scanning with the same engine as the iPhone app
and the page shows the results live.

### Start it on the Mac

Once, in Terminal on the Mac (Xcode must be installed):

```
git clone https://github.com/Chanlim-Choi/portScannerApp.git ~/portScannerApp
cd ~/portScannerApp
Web/start.sh
python3 Web/server.py --show-password
```

`Web/start.sh` builds the scanner, starts the server in the background on
port 8770 and prints the address to open. The password is made up on first
start; to choose your own, run `python3 Web/server.py --set-password`.

If git, swiftc or python3 say the Xcode license has not been accepted, run
`sudo xcodebuild -license accept` once.

### Running it day to day

- Is it running? `curl -s http://localhost:8770/api/session` answers
  `{"loggedIn": false}` when it is.
- Stop it with `Web/stop.sh`; scans that were running stop too.
- It does not start by itself after the Mac restarts (for example after an
  automatic macOS update): run `Web/start.sh` again.
- Update: `git pull`, then `Web/stop.sh` and `Web/start.sh` (it rebuilds the
  scanner when the code changed).
- Changing the password with `--set-password` works while the server runs and
  signs everyone out.
- Keep the page open while a scan runs: if the phone locks or you switch apps,
  Safari drops the connection and the Mac stops the scan.
- To listen on one network only, start the server with
  `python3 Web/server.py --bind <the Mac's address>`.

### Use it on the iPhone

1. Connect the iPhone to the same network as the Mac.
2. In Safari open the address `Web/start.sh` printed, such as
   `http://192.168.2.152:8770` (or `http://<Mac name>.local:8770`).
3. Sign in with the password.
4. Tap Share, then Add to Home Screen, to get an app icon that opens it
   full screen.

The Devices tab searches the Mac's network; tap a device to scan it. The Port
scan tab scans any address the Mac can reach.

### Good to know

- Scans come from the Mac, not the phone. Away from that network, the page
  is only reachable over a VPN into it.
- The page uses plain HTTP on your local network. The password keeps others
  on the network from using the Mac to scan, but someone able to watch the
  network traffic could read it. Do not open the port to the internet.
- The Mac's firewall lets the server in because it runs on Apple's own
  `python3`; the scanner itself only makes outgoing connections.
- Five sign-in tries from one address lock that address out for 10 minutes.
- The page only opens by the Mac's IP address or its own `NAME.local` name;
  other names are refused, which blocks tricks from other websites.
- Log: `~/Library/Logs/PortScannerWeb.log` (scan targets are not logged).

## iPhone app: build and install (Mac + Xcode)

You need Xcode 16 or newer, and an Xcode that supports your iPhone's iOS
version (for example Xcode 26 for an iPhone on iOS 26). If Xcode later says the
iPhone is unsupported or it "failed to prepare the device", update Xcode.

1. Copy this whole folder to the Mac (or clone it from GitHub).
2. Double-click `PortScanner.xcodeproj`. Do not open the folder itself or
   `Package.swift`: that opens the engine test package, which has no app.
3. Plug in the iPhone, unlock it and tap Trust.
4. Turn on Developer Mode: on the iPhone go to Settings > Privacy & Security >
   Developer Mode. After the restart, unlock the phone, tap Turn On and enter
   your passcode. If the switch is missing, keep the phone plugged in with
   Xcode open and look again.
5. In Xcode, pick the iPhone as the run destination in the bar at the top.
6. Xcode > Settings > Accounts: add your Apple ID. A free one is enough.
7. Click the PortScanner project, then the PortScanner target, then
   Signing & Capabilities. Set Team to your "Personal Team".
   - If Xcode says your team has no devices, check that the iPhone is plugged
     in and selected (step 5), then click Try Again.
   - If Xcode says the bundle identifier is not available, change it once to
     something unique, for example `dev.local.portscanner.<random letters>`,
     and keep it (see the limits below).
8. Press Run. If the Mac asks for your login password for codesign, enter it
   and click Always Allow.
9. The first time, Xcode installs the app but cannot open it. On the iPhone go
   to Settings > General > VPN & Device Management, tap your Apple ID under
   Developer App, tap Trust (this needs internet), then press Run again.

If Xcode offers "Update to recommended settings", you can accept or ignore it.

### Limits of a free Apple ID

- The app stops opening after 7 days. Plug the phone in and press Run again;
  your settings stay.
- At most 3 of your own free-signed apps can be on a phone at once.
- At most 10 new bundle identifiers per 7 days, so pick one and keep it.

### If the project file will not open

Create a new project instead. Save it somewhere else (not in this folder,
which already has a `PortScanner` folder):

1. File > New > Project > iOS App, named PortScanner, Interface SwiftUI,
   Language Swift.
2. Delete the two Swift files it generates, and drag in the contents of this
   folder's `PortScanner` folder (the `Engine` and `UI` folders and
   `PortScannerApp.swift`). Also copy `PortScanner-Info.plist` into the new
   project's top folder, next to the new `.xcodeproj` (not inside the app's
   `PortScanner` folder, or Xcode copies it into the app as a file).
3. In the target's Build Settings set: Minimum Deployments iOS 16.0, Swift
   Language Version Swift 5. On Xcode 26 also set Default Actor Isolation to
   nonisolated and Approachable Concurrency to No.
4. In the target's Info tab add "Privacy - Local Network Usage Description"
   (any short sentence) and "Bundle display name" = Port Scanner.
5. In Build Settings set "Info.plist File" to `PortScanner-Info.plist` and
   leave "Generate Info.plist File" on Yes. That file lists the Bonjour
   service types; without it iOS blocks Bonjour and the Devices tab finds far
   fewer devices, with no names or models.

## First scan

The first device search or scan makes iOS ask for Local Network access. Tap
Allow, then run it again: probes sent while the question was on screen are
counted as unanswered.

Keep the app on screen while it scans. The screen will not auto-lock during a
scan; if you switch apps, the scan stops and says so.

## What it does now

### Devices tab (phase 2)

- "Find devices" sweeps your Wi-Fi network (like `nmap -sn`): ping (ICMP)
  first, then TCP connections for devices that ignore ping, while listening
  for Bonjour announcements from 34 kinds of services (AirPlay, Google Cast,
  printers, file sharing, HomeKit, Sonos, SSH and more). On networks larger
  than 4,096 addresses only the 256 around the phone are searched.
- Each device shows the best name found (its Bonjour name, or the name it
  gives for its own address over Bonjour or in the router's DNS), its model
  when the device announces one (Apple models in plain words, such as
  "HomePod mini"), response time, and how it was found. The phone running the
  app is labelled "This device".
- Tap a device for its details and Bonjour services, then Quick, Standard or
  All-ports scan it in one tap.

### Port scan tab (phase 1)

- Targets: single IP, hostname, CIDR block, nmap-style ranges (`10.0.0.1-50`,
  `10.0.0.100-`, `10.0.0-2.*`), full ranges (`10.0.0.1-10.0.0.20`), IPv6, and
  several targets separated by spaces. Up to 4096 addresses per scan.
  "Use my network" fills in the Wi-Fi subnet (the /24 around the phone on very
  large networks).
- TCP connect scan (nmap `-sT`) reporting open / closed / filtered.
- Port sets: top 100, top 1000, all 65535, or a custom list (`22,80,8000-8100`).
- Speed presets modelled on nmap `-T2` to `-T5`. Each scan starts with a few
  connections and widens, so the first packets to a device are not dropped.
- Host discovery before scanning a range (ping, then TCP for quiet hosts),
  with a `-Pn` switch to skip it.

## What iOS does not allow

No raw sockets, so no SYN/FIN/Xmas scans, no OS fingerprinting, no MAC
addresses or vendor lookup, no packet spoofing.

For the Devices tab this means no ARP scan, which is how computers find every
device on a LAN. A device that ignores ping, has none of the five probed TCP
ports (22, 80, 443, 445, 62078) answering, and announces nothing over Bonjour
does not appear. Names come only from Bonjour and the router's DNS. Devices
that only have IPv6 addresses (Thread and Matter accessories) are not listed.

## Checking the engine without an iPhone

The parsers and scan engine are plain Swift and have unit tests that use a fake
network. On a Mac run `swift test` in this folder. On Windows, with Docker,
from a Command Prompt in this folder:

```
docker run --rm -v "%cd%:/src:ro" -w /src swift:6.2 swift test --scratch-path /tmp/build
```

The a-Shell menu has its own tests. With Docker, from Git Bash, macOS or Linux,
`bash a-Shell/test.sh` runs it against stand-in devices on a private network.

Every push to GitHub also runs these tests on Linux and builds the iPhone app,
unsigned, on a macOS runner (`.github/workflows/build.yml`), and checks that
the built app's Info.plist has the Bonjour list and Local Network message.
The result is on the repository's Actions tab.

## Checking the real networking code on a Mac

macOS shares iOS's networking stack, so the Apple-only code (ping socket,
Bonjour browsing, name lookups, TCP probes) can be tried on a Mac without an
iPhone. From this folder:

```
swiftc -O PortScanner/Engine/*.swift Tools/LiveCheck/main.swift -o /tmp/livecheck
/tmp/livecheck bonjour            # Bonjour services and their addresses
/tmp/livecheck names 192.168.1.20 # the name a device gives for its address
/tmp/livecheck ping 192.168.1.1   # ICMP round-trip time
/tmp/livecheck ports 127.0.0.1 22,80,443
/tmp/livecheck discover           # the Devices tab's whole search
```

Only search or scan networks you are allowed to test.

## Next phases

3. Service detection: banners, HTTP title and server, TLS certificate, SSH version.
4. Convenience: saved profiles, scan history, export, app icon, optional UDP.

Scan only networks you own or are allowed to test.
