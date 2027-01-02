// The vz launcher's runner (package launch): boots one Linux VM under Apple's
// Virtualization framework, its serial console on standard output, and runs
// until the VM stops or SIGTERM comes, at which it ends the VM. What it says
// itself is on standard error. The VM has one CPU, an entropy device and the
// NICs given, and no disk, shared directory or VM socket. A NIC is
// "fd:<n>:<mac>", a connected datagram socket this process inherited, or
// "nat:<mac>", VZ's NAT.
//
// usage: vzrun --kernel F --initrd F --append S --memory-mib N --nic SPEC [--nic SPEC]
//
// Who starts it builds it, and signs it with vzrun.entitlements:
//
//   swiftc -O -o vzrun main.swift -framework Virtualization
//   codesign -s - -f --entitlements vzrun.entitlements vzrun
//
// Its command line may change with any commit of the harness, so it is built
// from the commit of the harness that starts it.
import Foundation
import Virtualization

func say(_ msg: String) {
    FileHandle.standardError.write(("vzrun: " + msg + "\n").data(using: .utf8)!)
}

func fail(_ msg: String) -> Never {
    say(msg)
    exit(2)
}

var kernel = ""
var initrd = ""
var append = ""
var memoryMiB: UInt64 = 0
var specs: [String] = []
let words = Array(CommandLine.arguments.dropFirst())
var at = 0
while at + 1 < words.count {
    let value = words[at + 1]
    switch words[at] {
    case "--kernel": kernel = value
    case "--initrd": initrd = value
    case "--append": append = value
    case "--memory-mib": memoryMiB = UInt64(value) ?? 0
    case "--nic": specs.append(value)
    default: fail("unknown argument \(words[at])")
    }
    at += 2
}
if kernel.isEmpty || initrd.isEmpty || memoryMiB == 0 || specs.isEmpty || at != words.count { fail("arguments are missing") }

func nic(_ spec: String) -> VZVirtioNetworkDeviceConfiguration {
    let net = VZVirtioNetworkDeviceConfiguration()
    var mac = ""
    if spec.hasPrefix("nat:") {
        mac = String(spec.dropFirst(4))
        net.attachment = VZNATNetworkDeviceAttachment()
    } else {
        let parts = spec.split(separator: ":", maxSplits: 2).map(String.init)
        guard parts.count == 3, parts[0] == "fd", let fd = Int32(parts[1]) else { fail("bad NIC \(spec)") }
        mac = parts[2]
        net.attachment = VZFileHandleNetworkDeviceAttachment(
            fileHandle: FileHandle(fileDescriptor: fd, closeOnDealloc: false))
    }
    guard let address = VZMACAddress(string: mac) else { fail("bad MAC address \(mac)") }
    net.macAddress = address
    return net
}

let boot = VZLinuxBootLoader(kernelURL: URL(fileURLWithPath: kernel))
boot.initialRamdiskURL = URL(fileURLWithPath: initrd)
boot.commandLine = append
let config = VZVirtualMachineConfiguration()
config.bootLoader = boot
config.cpuCount = 1
config.memorySize = memoryMiB * 1024 * 1024
let serial = VZVirtioConsoleDeviceSerialPortConfiguration()
serial.attachment = VZFileHandleSerialPortAttachment(
    fileHandleForReading: nil, fileHandleForWriting: FileHandle.standardOutput)
config.serialPorts = [serial]
config.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]
config.networkDevices = specs.map(nic)
do { try config.validate() } catch { fail("configuration refused: \(error)") }

final class Watcher: NSObject, VZVirtualMachineDelegate {
    func guestDidStop(_ vm: VZVirtualMachine) {
        say("the VM stopped")
        exit(0)
    }
    func virtualMachine(_ vm: VZVirtualMachine, didStopWithError error: Error) {
        fail("the VM stopped with an error: \(error)")
    }
}

let vm = VZVirtualMachine(configuration: config)
let watcher = Watcher()
vm.delegate = watcher

// The default action would end this process and leave the VM's end to the
// framework; the launcher must know the VM is gone when this process is.
signal(SIGTERM, SIG_IGN)
let term = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .main)
term.setEventHandler {
    vm.stop { error in
        if let error = error { fail("the VM does not stop: \(error)") }
        exit(0)
    }
}
term.resume()

vm.start { result in
    if case .failure(let error) = result { fail("the VM does not start: \(error)") }
}
RunLoop.main.run()
