// The scanner the web app runs on the Mac. It uses the same engine as the
// iPhone app and prints one JSON object per line, which Web/server.py streams
// to the browser. Build with Web/build.sh.
//
//   scanner info
//   scanner discover [cidr]
//   scanner scan <targets> <quick|standard|all|port list> <polite|normal|aggressive|insane> <0|1 skip discovery>
import Foundation

func emit(_ object: [String: Any]) {
    guard JSONSerialization.isValidJSONObject(object),
          var data = try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys]) else {
        return
    }
    data.append(0x0A)
    FileHandle.standardOutput.write(data)
}

func fail(_ message: String) -> Never {
    emit(["event": "error", "message": message])
    exit(1)
}

func optional<T>(_ value: T?) -> Any {
    value.map { $0 as Any } ?? NSNull()
}

func deviceJSON(_ device: Device) -> [String: Any] {
    let services: [[String: Any]] = device.services.map { service in
        [
            "type": service.type,
            "title": service.title,
            "name": service.displayName,
            "detail": service.detail,
            "port": optional(service.port.map { Int($0) }),
        ]
    }
    return [
        "address": device.address,
        "title": device.isThisDevice ? "This Mac (the server)" : device.title,
        "subtitle": device.subtitle,
        "hostName": optional(device.hostName),
        "model": optional(device.model),
        "modelDescription": optional(device.modelDescription),
        "latencyMs": optional(device.latency.map { ($0 * 10_000).rounded() / 10 }),
        "methods": DiscoveryMethod.allCases.filter { device.methods.contains($0) }.map { $0.title },
        "isThisDevice": device.isThisDevice,
        "kind": device.kind.rawValue,
        "sortKey": Int(device.sortKey),
        "services": services,
    ]
}

func addresses(in cidr: String) -> [String] {
    guard let targets = try? TargetParser.parse(cidr) else {
        fail("\"\(cidr)\" is not a network block this app can search.")
    }
    return targets.compactMap { target -> String? in
        if case let .address(address) = target {
            return address
        }
        return nil
    }
}

// Exit when the web server that started this scanner goes away (stopped,
// crashed or killed), so no scan is ever left running on its own.
let parentPID = getppid()
let parentWatch = DispatchSource.makeProcessSource(identifier: parentPID, eventMask: .exit, queue: .global())
parentWatch.setEventHandler { exit(0) }
parentWatch.resume()
if parentPID == 1 || getppid() != parentPID {
    exit(0)
}

let arguments = Array(CommandLine.arguments.dropFirst())
guard let command = arguments.first else {
    fail("usage: scanner info | discover [cidr] | scan <targets> <ports> <timing> <skip>")
}
let rest = Array(arguments.dropFirst())
let network = LocalNetwork.current()

switch command {
case "info":
    emit([
        "event": "info",
        "address": optional(network?.address),
        "cidr": optional(network?.cidr),
        "prefix": optional(network?.prefix),
    ])

case "discover":
    guard let cidr = rest.first ?? network?.cidr else {
        fail("The Mac is not connected to a network.")
    }
    let list = addresses(in: cidr)
    emit(["event": "network", "cidr": cidr, "count": list.count, "wide": (network?.prefix ?? 24) < 20 && rest.isEmpty])
    var request = DiscoveryRequest(addresses: list, ownAddress: network?.address)
    // An explicit range means "only these addresses", Bonjour included.
    request.includeBonjourOutsideRange = rest.isEmpty
    for await event in DiscoveryEngine.run(request, using: .live) {
        switch event {
        case let .status(text):
            emit(["event": "status", "text": text])
        case let .progress(value):
            emit(["event": "progress", "value": value])
        case let .device(device):
            emit(["event": "device", "device": deviceJSON(device)])
        case .pingUnavailable:
            emit(["event": "pingUnavailable"])
        case .permissionDenied:
            emit(["event": "permissionDenied"])
        }
    }
    emit(["event": "done"])

case "scan":
    guard rest.count == 4 else {
        fail("usage: scanner scan <targets> <ports> <timing> <skip>")
    }
    let targets: [ScanTarget]
    let ports: [UInt16]
    do {
        targets = try TargetParser.parse(rest[0])
        switch rest[1] {
        case "quick": ports = TopPorts.top100
        case "standard": ports = TopPorts.top1000
        case "all": ports = (1...65535).map { UInt16($0) }
        default: ports = try PortParser.parse(rest[1])
        }
    } catch {
        fail(error.localizedDescription)
    }
    guard let timing = TimingTemplate(rawValue: rest[2]) else {
        fail("Unknown speed \"\(rest[2])\".")
    }
    let request = ScanRequest(targets: targets, ports: ports, timing: timing, skipDiscovery: rest[3] == "1")
    emit(["event": "start", "targets": targets.count, "ports": ports.count])

    for await event in ScanEngine.run(request, using: .live) {
        switch event {
        case let .status(text):
            emit(["event": "status", "text": text])
        case let .unresolved(name):
            emit(["event": "unresolved", "name": name])
        case let .discovered(up, total):
            emit(["event": "discovered", "up": up, "total": total])
        case let .hostStarted(id, label, address):
            emit(["event": "hostStarted", "id": id, "label": label, "address": address])
        case let .port(hostID, port, state):
            emit(["event": "port", "hostID": hostID, "port": Int(port), "state": state.rawValue, "service": ServiceNames.name(for: port)])
        case let .hostFinished(id, closed, filtered):
            emit(["event": "hostFinished", "id": id, "closed": closed, "filtered": filtered])
        case let .progress(value):
            emit(["event": "progress", "value": value])
        case .permissionDenied:
            emit(["event": "permissionDenied"])
        }
    }
    emit(["event": "done"])

default:
    fail("Unknown command \"\(command)\".")
}
