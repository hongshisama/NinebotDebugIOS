import Foundation
import CoreBluetooth
import CommonCrypto

final class BLEClient: NSObject, ObservableObject {
    static let serviceNordic = CBUUID(string: "6e400001-b5a3-f393-e0a9-e50e24dcca9e")
    static let txNordic = CBUUID(string: "6e400002-b5a3-f393-e0a9-e50e24dcca9e")
    static let rxNordic = CBUUID(string: "6e400003-b5a3-f393-e0a9-e50e24dcca9e")
    static let serviceNinebot = CBUUID(string: "6e400001-0000-0000-006e-696e65626f74")
    static let txNinebot = CBUUID(string: "6e400002-0000-0000-006e-696e65626f74")
    static let rxNinebot = CBUUID(string: "6e400003-0000-0000-006e-696e65626f74")

    @Published var log: String = ""
    @Published var connected = false
    @Published var authenticated = false
    @Published var scannedDevices: [(name: String, device: CBPeripheral, rssi: Int)] = []

    private var central: CBCentralManager!
    private var peripheral: CBPeripheral?
    private var tx: CBCharacteristic?
    private var rx: CBCharacteristic?
    private var enc: NinebotEncryption2?
    private var deviceName = ""

    private var counter = 2
    private var highestReceived = -1
    private var pending: Pending?
    private var receiveBuffer = [UInt8]()

    private var serialBytes: [UInt8]?
    private var authParameter: [UInt8]?
    private var savedKey = false

    private let queue = DispatchQueue(label: "ble.operations")

    struct Pending {
        let predicate: ([UInt8]) -> Bool
        let initial: Bool
        let timeout: DispatchWorkItem
        let completion: (Result<[UInt8], Error>) -> Void
        var interim: (([UInt8]) -> Void)?
    }

    override init() {
        super.init()
        central = CBCentralManager(delegate: self, queue: .main)
    }

    func appendLog(_ s: String) {
        DispatchQueue.main.async {
            let fmt = DateFormatter()
            fmt.dateFormat = "HH:mm:ss"
            self.log += "[\(fmt.string(from: Date()))] \(s)\n"
        }
    }

    func startScan() {
        guard central.state == .poweredOn else {
            appendLog("蓝牙未开启或权限未授权")
            return
        }
        scannedDevices = []
        central.scanForPeripherals(withServices: nil, options: [CBCentralManagerScanOptionAllowDuplicatesKey: false])
        appendLog("开始扫描 BLE 设备…")
    }

    func stopScan() { central.stopScan() }

    func connect(_ device: CBPeripheral, name: String) {
        stopScan()
        deviceName = name
        peripheral = device
        device.delegate = self
        central.connect(device, options: nil)
        appendLog("连接 \(name) …")
    }

    func disconnect() {
        if let p = peripheral { central.cancelPeripheralConnection(p) }
        peripheral = nil
        tx = nil; rx = nil
        authenticated = false
        connected = false
    }

    // MARK: - 帧写入
    private func writeWire(_ wire: [UInt8]) throws {
        guard let tx = tx, let p = peripheral else {
            throw NSError(domain: "BLE", code: 1, userInfo: [NSLocalizedDescriptionKey: "写入通道不可用"])
        }
        let data = Data(wire)
        let type: CBCharacteristicWriteType = tx.properties.contains(.writeWithoutResponse) ? .withoutResponse : .withResponse
        p.writeValue(data, for: tx, type: type)
    }

    private func nextCounter() -> Int {
        let v = counter
        counter += 1
        return v
    }

    private func sendAndWait(_ plain: [UInt8], predicate: @escaping ([UInt8]) -> Bool,
                             initial: Bool = false, timeout: TimeInterval = 6,
                             stage: String = "请求") async throws -> [UInt8] {
        if pending != nil {
            throw NSError(domain: "BLE", code: 2, userInfo: [NSLocalizedDescriptionKey: "上一条请求尚未完成"])
        }
        let wire: [UInt8]
        if initial {
            wire = try enc!.encryptInitial(plain)
        } else {
            wire = try enc!.encryptFrame(counter: nextCounter(), plain: plain)
        }

        return try await withCheckedThrowingContinuation { continuation in
            let work = DispatchWorkItem {
                if self.pending != nil {
                    self.pending = nil
                    continuation.resume(throwing: NSError(domain: "BLE", code: 3,
                        userInfo: [NSLocalizedDescriptionKey: "车辆响应超时（等待\(stage)）"]))
                }
            }
            let p = Pending(predicate: predicate, initial: initial, timeout: work,
                            completion: { result in continuation.resume(with: result) })
            self.pending = p
            DispatchQueue.main.asyncAfter(deadline: .now() + timeout, execute: work)
            do { try self.writeWire(wire) }
            catch {
                p.timeout.cancel()
                self.pending = nil
                continuation.resume(throwing: error)
            }
        }
    }

    private func sendNoWait(_ plain: [UInt8]) throws {
        let wire = try enc!.encryptFrame(counter: nextCounter(), plain: plain)
        try writeWire(wire)
    }

    private func handleNotification(_ data: Data) {
        receiveBuffer.append(contentsOf: [UInt8](data))
        while receiveBuffer.count >= 3 {
            if receiveBuffer[0] != 0x5A || receiveBuffer[1] != 0xA5 {
                receiveBuffer.removeFirst()
                continue
            }
            let wireLen = Int(receiveBuffer[2]) + 13
            if receiveBuffer.count < wireLen { break }
            let wire = Array(receiveBuffer.prefix(wireLen))
            receiveBuffer.removeFirst(wireLen)
            handleFrame(wire)
        }
    }

    private func handleFrame(_ wire: [UInt8]) {
        guard let p = pending else { return }
        let plain: [UInt8]
        if p.initial {
            plain = enc!.decryptInitial(wire)
        } else {
            do {
                let d = try enc!.decryptFrame(wire)
                if !d.valid { appendLog("MAC 校验失败"); return }
                if d.counter <= highestReceived { return }
                highestReceived = d.counter
                counter = max(counter, d.counter + 1)
                plain = d.plain
            } catch { appendLog("解密失败: \(error)"); return }
        }
        guard plain.count >= 7, plain.count == Int(plain[2]) + 7 else { return }
        if p.predicate(plain) {
            p.timeout.cancel()
            pending = nil
            p.completion(.success(plain))
        } else if let interim = p.interim {
            interim(plain)
        }
    }

    // MARK: - 协议
    func handshake() async {
        do {
            enc = try NinebotEncryption2(bluetoothName: deviceName)
            appendLog("Encryption2 初始化完成")
            let frame = try await sendAndWait([0x5A,0xA5,0x00,0x3E,0x04,0x5B,0x00],
                predicate: { $0.count >= 37 && $0[3] == 0x04 && $0[5] == 0x5B },
                initial: true, stage: "precomm")
            savedKey = frame[6] != 0
            authParameter = Array(frame[7..<23])
            serialBytes = Array(frame[23..<37])
            let serial = String(bytes: serialBytes!, encoding: .ascii)?.replacingOccurrences(of: "\0", with: "").uppercased() ?? ""
            appendLog("precomm: savedKey=\(savedKey) serial=\(serial)")
        } catch {
            appendLog("握手失败: \(error.localizedDescription)")
        }
    }

    func authenticate(password: [UInt8]) async throws {
        guard let auth = authParameter, let serial = serialBytes else {
            throw NSError(domain: "BLE", code: 4, userInfo: [NSLocalizedDescriptionKey: "请先完成 precomm"])
        }
        try enc!.establish(password16: password, auth16: auth)
        counter = 2; highestReceived = -1
        let frame = try await sendAndWait([0x5A,0xA5,0x0E,0x3E,0x04,0x5D,0x00] + serial,
            predicate: { $0.count >= 7 && $0[3] == 0x04 && $0[5] == 0x5D }, stage: "认证")
        guard frame[6] == 1 else {
            throw NSError(domain: "BLE", code: 5, userInfo: [NSLocalizedDescriptionKey: "车辆拒绝认证"])
        }
        authenticated = true
        DispatchQueue.main.async { self.authenticated = true }
        appendLog("认证成功")
    }

    func loginDefault() async throws {
        guard let auth = authParameter else { throw NSError(domain: "BLE", code: 6, userInfo: nil) }
        guard savedKey else {
            throw NSError(domain: "BLE", code: 7, userInfo: [NSLocalizedDescriptionKey: "车辆没有已保存密钥，请先临时配对"])
        }
        let pwd = enc!.defaultPassword
        try await authenticate(password: pwd)
    }

    func pair() async throws -> [UInt8] {
        guard let auth = authParameter, let serial = serialBytes else { throw NSError(domain: "BLE", code: 8, userInfo: nil) }
        let secret = Self.randomBytes(32)
        let pwd = Array(secret.prefix(16))
        try enc!.establish(password16: pwd, auth16: auth)
        counter = 2; highestReceived = -1

        for _ in 0..<3 {
            try sendNoWait([0x5A,0xA5,0x0E,0x3E,0x04,0x5D,0x00] + serial)
            try await Task.sleep(nanoseconds: 510_000_000)
        }
        try enc!.establishPairing(auth16: auth)
        highestReceived = -1
        appendLog("请在车机上按确认键…")

        let frame = try await sendAndWait([0x5A,0xA5,0x20,0x3E,0x04,0x5C,0x00] + secret,
            predicate: { $0.count >= 7 && $0[3] == 0x04 && $0[5] == 0x5C && $0[6] != 0 },
            timeout: 60, stage: "配对")
        guard frame[6] == 1 else {
            throw NSError(domain: "BLE", code: 9, userInfo: [NSLocalizedDescriptionKey: "车辆拒绝配对"])
        }
        try await authenticate(password: pwd)
        appendLog("配对成功，密钥: \(pwd.map { String(format: "%02x", $0) }.joined())")
        return pwd
    }

    // MARK: - IAP 刷写
    func buildFrame(board: Int, cmd: Int, index: Int, data: [UInt8]) -> [UInt8] {
        [0x5A, 0xA5, UInt8(data.count & 0xFF), 0x3E, UInt8(board & 0xFF), UInt8(cmd & 0xFF), UInt8(index & 0xFF)] + data
    }

    func iapCrc(_ data: [UInt8]) -> UInt32 {
        var sum: UInt32 = 0
        for b in data { sum &+= UInt32(b) }
        return ~sum
    }

    func flash(board: Int, firmware: [UInt8], tft: Bool,
               progress: @escaping (Int, String) -> Void) async throws {
        let crc = iapCrc(firmware)
        let packetCount = (firmware.count + 127) / 128
        var beginPayload: [UInt8]
        if tft {
            var md5 = [UInt8](repeating: 0, count: 16)
            var input = firmware
            input.withUnsafeMutableBytes { p in
                _ = CC_MD5(p.baseAddress, CC_LONG(firmware.count), &md5)
            }
            beginPayload = int32le(UInt32(firmware.count)) + md5
        } else {
            beginPayload = int32le(UInt32(firmware.count))
        }

        let beginResp = try await sendAndWait(buildFrame(board: board, cmd: 7, index: 0, data: beginPayload),
            predicate: { $0.count >= 7 && $0[3] == UInt8(board) && $0[4] == 0x3E && $0[5] >= 7 && $0[5] <= 11 },
            timeout: tft ? 5 : 3, stage: "IAP BEGIN")
        guard beginResp[6] == 0 else {
            throw NSError(domain: "BLE", code: 10, userInfo: [NSLocalizedDescriptionKey: "IAP BEGIN 被拒 status=\(beginResp[6])"])
        }
        appendLog("IAP BEGIN 成功，共 \(packetCount) 包")

        var retry = 0
        for i in 0..<packetCount {
            let off = i * 128
            var chunk = Array(firmware[off..<min(off + 128, firmware.count)])
            if chunk.count < 128 { chunk += [UInt8](repeating: 0, count: 128 - chunk.count) }
            let resp = try await sendAndWait(buildFrame(board: board, cmd: 8, index: i & 0xFF, data: chunk),
                predicate: { $0.count >= 7 && $0[3] == UInt8(board) && $0[4] == 0x3E && $0[5] >= 7 && $0[5] <= 11 },
                timeout: 5, stage: "WRITE \(i)")
            let status = resp[6]
            if status == 5 && retry < 3 {
                retry += 1
                appendLog("包 \(i) 请求重传 \(retry)/3")
                continue
            }
            guard status == 0 else {
                throw NSError(domain: "BLE", code: 11, userInfo: [NSLocalizedDescriptionKey: "WRITE 失败 status=\(status) packet=\(i)"])
            }
            retry = 0
            if i % 20 == 0 || i == packetCount - 1 {
                let pct = min(99, (i + 1) * 100 / packetCount)
                progress(pct, "\(i + 1)/\(packetCount)")
            }
            if tft && i < packetCount - 1 { try await Task.sleep(nanoseconds: 10_000_000) }
        }

        let crcResp = try await sendAndWait(buildFrame(board: board, cmd: 9, index: 0, data: int32le(crc)),
            predicate: { $0.count >= 7 && $0[3] == UInt8(board) && $0[4] == 0x3E && $0[5] >= 7 && $0[5] <= 11 },
            timeout: 5, stage: "IAP CRC")
        guard crcResp[6] == 0 else {
            throw NSError(domain: "BLE", code: 12, userInfo: [NSLocalizedDescriptionKey: "CRC 被拒 status=\(crcResp[6])"])
        }
        try sendNoWait(buildFrame(board: board, cmd: 10, index: 0, data: []))
        try await Task.sleep(nanoseconds: 1_500_000_000)
        progress(100, "完成")
        appendLog("刷写完成")
    }

    private func int32le(_ v: UInt32) -> [UInt8] {
        [UInt8(v & 0xFF), UInt8((v >> 8) & 0xFF), UInt8((v >> 16) & 0xFF), UInt8((v >> 24) & 0xFF)]
    }

    static func randomBytes(_ n: Int) -> [UInt8] {
        var b = [UInt8](repeating: 0, count: n)
        _ = SecRandomCopyBytes(kSecRandomDefault, n, &b)
        return b
    }
}

// MARK: - CBCentralManagerDelegate
extension BLEClient: CBCentralManagerDelegate {
    func centralManagerDidUpdateState(_ central: CBCentralManager) {
        if central.state != .poweredOn { appendLog("蓝牙不可用: \(central.state.rawValue)") }
    }
    func centralManager(_ central: CBCentralManager, didDiscover peripheral: CBPeripheral,
                        advertisementData: [String : Any], rssi RSSI: NSNumber) {
        let name = advertisementData[CBAdvertisementDataLocalNameKey] as? String ?? peripheral.name ?? ""
        if name.isEmpty { return }
        if name.hasPrefix("NBNavi") { return }
        DispatchQueue.main.async {
            if !self.scannedDevices.contains(where: { $0.device.identifier == peripheral.identifier }) {
                self.scannedDevices.append((name, peripheral, RSSI.intValue))
            }
        }
    }
    func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
        DispatchQueue.main.async { self.connected = true }
        appendLog("GATT 已连接，发现服务…")
        peripheral.discoverServices(nil)
    }
    func centralManager(_ central: CBCentralManager, didFailToConnect peripheral: CBPeripheral, error: Error?) {
        appendLog("连接失败: \(error?.localizedDescription ?? "未知")")
    }
    func centralManager(_ central: CBCentralManager, didDisconnectPeripheral peripheral: CBPeripheral, error: Error?) {
        DispatchQueue.main.async { self.connected = false; self.authenticated = false }
        appendLog("已断开")
    }
}

// MARK: - CBPeripheralDelegate
extension BLEClient: CBPeripheralDelegate {
    func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: Error?) {
        guard let services = peripheral.services else { return }
        for s in services {
            if s.uuid == Self.serviceNordic || s.uuid == Self.serviceNinebot {
                peripheral.discoverCharacteristics(nil, for: s)
            }
        }
    }
    func peripheral(_ peripheral: CBPeripheral, didDiscoverCharacteristicsFor service: CBService, error: Error?) {
        guard let chars = service.characteristics else { return }
        let txUUID = service.uuid == Self.serviceNordic ? Self.txNordic : Self.txNinebot
        let rxUUID = service.uuid == Self.serviceNordic ? Self.rxNordic : Self.rxNinebot
        for c in chars {
            if c.uuid == txUUID { tx = c }
            if c.uuid == rxUUID {
                rx = c
                peripheral.setNotifyValue(true, for: c)
            }
        }
        appendLog("TX/RX 特征已找到")
        Task { await handshake() }
    }
    func peripheral(_ peripheral: CBPeripheral, didUpdateNotificationStateFor characteristic: CBCharacteristic, error: Error?) {
        if let e = error { appendLog("通知启用失败: \(e)") }
    }
    func peripheral(_ peripheral: CBPeripheral, didUpdateValueFor characteristic: CBCharacteristic, error: Error?) {
        if let data = characteristic.value { handleNotification(data) }
    }
}
