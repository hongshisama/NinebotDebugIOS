import SwiftUI
import UniformTypeIdentifiers
import CommonCrypto

struct ContentView: View {
    @StateObject private var ble = BLEClient()
    @State private var selectedFirmware = ""
    @State private var customFirmware: [UInt8]? = nil
    @State private var customFirmwareName = ""
    @State private var keyText = ""
    @State private var progress: Int = 0
    @State private var progressText = ""
    @State private var showFilePicker = false
    @State private var showDisclaimer = true
    @State private var flashing = false

    private let firmwares: [Firmware] = Firmware.all

    var body: some View {
        NavigationView {
            ScrollView {
                VStack(spacing: 16) {
                    // 车辆
                    GroupBox("车辆") {
                        VStack(alignment: .leading, spacing: 8) {
                            HStack {
                                Text(ble.connected ? "● 已连接" : "○ 未连接")
                                    .foregroundColor(ble.connected ? .green : .secondary)
                                Text(ble.authenticated ? "● 已认证" : "○ 未认证")
                                    .foregroundColor(ble.authenticated ? .green : .secondary)
                                Spacer()
                            }
                            if ble.scannedDevices.isEmpty {
                                Button("扫描设备") { ble.startScan() }
                                    .buttonStyle(.borderedProminent)
                            } else {
                                ForEach(ble.scannedDevices, id: \.device.identifier) { hit in
                                    Button("\(hit.name)  (\(hit.rssi) dBm)") {
                                        ble.connect(hit.device, name: hit.name)
                                    }
                                    .buttonStyle(.bordered)
                                }
                                Button("停止扫描") { ble.stopScan() }
                                    .buttonStyle(.bordered)
                            }
                            if ble.connected {
                                Button("断开") { ble.disconnect() }
                                    .buttonStyle(.bordered)
                                Button("临时配对（需按车机确认键）") {
                                    Task { try? await ble.pair() }
                                }
                                .buttonStyle(.bordered)
                                Button("默认密钥登录") {
                                    Task { try? await ble.loginDefault() }
                                }
                                .buttonStyle(.bordered)
                                HStack {
                                    TextField("16字节密钥（32位hex）", text: $keyText)
                                        .textFieldStyle(.roundedBorder)
                                        .autocapitalization(.none)
                                    Button("登录") {
                                        let bytes = hexBytes(keyText)
                                        if bytes.count == 16 {
                                            Task { try? await ble.authenticate(password: bytes) }
                                        } else { ble.appendLog("密钥必须为16字节") }
                                    }
                                    .buttonStyle(.bordered)
                                }
                            }
                        }
                    }

                    // 固件
                    GroupBox("固件") {
                        VStack(alignment: .leading, spacing: 8) {
                            Picker("内置固件（v2.8.1）", selection: $selectedFirmware) {
                                Text("-- 请选择 --").tag("")
                                ForEach(firmwares) { fw in
                                    Text(fw.name).tag(fw.id)
                                }
                            }
                            Button("加载固件并校验") {
                                guard let fw = firmwares.first(where: { $0.id == selectedFirmware }) else { return }
                                Task {
                                    do {
                                        let data = try await FirmwareLoader.load(fw)
                                        customFirmware = data
                                        customFirmwareName = fw.name
                                        ble.appendLog("固件校验通过: \(fw.name) \(data.count)字节")
                                    } catch {
                                        ble.appendLog("固件加载失败: \(error.localizedDescription)")
                                    }
                                }
                            }
                            .buttonStyle(.bordered)

                            Button("选择自定义 .bin 文件") { showFilePicker = true }
                                .buttonStyle(.bordered)

                            if !customFirmwareName.isEmpty {
                                Text("已就绪: \(customFirmwareName) \(customFirmware?.count ?? 0)字节")
                                    .font(.caption).foregroundColor(.green)
                            }

                            if flashing {
                                ProgressView(value: Float(progress), total: 100)
                                Text(progressText).font(.caption)
                            }

                            HStack {
                                Button("写入 DIS 0x01") { flash(board: 0x01) }
                                    .buttonStyle(.borderedProminent)
                                    .disabled(!ble.authenticated || customFirmware == nil || flashing)
                                Button("写入 TFT 0x23") { flash(board: 0x23) }
                                    .buttonStyle(.borderedProminent)
                                    .disabled(!ble.authenticated || customFirmware == nil || flashing)
                            }
                        }
                    }

                    // 日志
                    GroupBox("日志") {
                        ScrollView {
                            Text(ble.log)
                                .font(.system(size: 10, design: .monospaced))
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .textSelection(.enabled)
                        }
                        .frame(height: 260)
                    }
                }
                .padding()
            }
            .navigationTitle("九号调试 iOS")
        }
        .sheet(isPresented: $showDisclaimer) {
            DisclaimerView(onAccept: { showDisclaimer = false })
        }
        .sheet(isPresented: $showFilePicker) {
            DocumentPicker { url in
                guard let url = url else { return }
                do {
                    let data = try Data(contentsOf: url)
                    customFirmware = [UInt8](data)
                    customFirmwareName = url.lastPathComponent
                    ble.appendLog("自定义固件就绪: \(url.lastPathComponent) \(data.count)字节")
                } catch {
                    ble.appendLog("读取失败: \(error.localizedDescription)")
                }
            }
        }
    }

    private func flash(board: Int) {
        guard let fw = customFirmware else { return }
        flashing = true
        progress = 0
        Task {
            do {
                try await ble.flash(board: board, firmware: fw, tft: board == 0x23) { pct, text in
                    DispatchQueue.main.async { self.progress = pct; self.progressText = text }
                }
            } catch {
                ble.appendLog("刷写失败: \(error.localizedDescription)")
            }
            DispatchQueue.main.async { self.flashing = false }
        }
    }
}

struct Firmware: Identifiable {
    let id: String
    let name: String
    let file: String
    let sha: String
    let size: Int

    static let all: [Firmware] = [
        Firmware(id: "f2z865speed", name: "F2z 110 v865 表显解锁", file: "F2Z_DIS_v865_25.bin",
                 sha: "8ada27246f41818f41cc9333c0eff4798119b578fa7abb0e6c61165f21861672", size: 412840),
        Firmware(id: "f2z865stock", name: "F2z 110 v865 原厂", file: "F2Z_DIS_v865_stock.bin",
                 sha: "67550fb0783ce6d202b0437d656d4a0c5049b34d567785166303061c66bea9d4", size: 412840),
        Firmware(id: "f2z865rescue", name: "F2z 110 v865 兼容救砖", file: "F2Z_DIS_v865_rescue.bin",
                 sha: "3737f0a709b95820035c4f44ec458784eaab8545e5068dded0aa653a5baf72c9", size: 412840),
        Firmware(id: "f2z2401speed", name: "F2z 110 Max v2401 表显解锁", file: "F2Z_110MAX_DIS_2401_speed.bin",
                 sha: "30f8b20f906e0fbe3b8988970099cb7aa4873ebe4c53358f57671ee8e0fb37e0", size: 423320),
        Firmware(id: "f2z2401stock", name: "F2z 110 Max v2401 原厂", file: "F2Z_110MAX_DIS_2401_stock.bin",
                 sha: "d75f06bab03a5d5c774066b00f5dfb3878c66dee5dfe8e1d795459dbad4740f2", size: 423320),
        Firmware(id: "f2ztft", name: "F2z 110 TFT v342 彩屏", file: "F2Z_110MAX_TFT_v342.bin",
                 sha: "65973f1858607d63f0a0f2e98580fcb1f835e1afc5280c5bcfcae788775acfc1", size: 1791552),
    ]
}

enum FirmwareLoader {
    static let base = "https://raw.githubusercontent.com/EVWD1337/NinebotDebug/v2.8.1/app/src/main/assets/"

    static func load(_ fw: Firmware) async throws -> [UInt8] {
        guard let url = URL(string: base + fw.file) else { throw URLError(.badURL) }
        let (data, resp) = try await URLSession.shared.data(from: url)
        guard (resp as? HTTPURLResponse)?.statusCode == 200 else { throw URLError(.badServerResponse) }
        guard data.count == fw.size else {
            throw NSError(domain: "FW", code: 1, userInfo: [NSLocalizedDescriptionKey: "大小不符: \(data.count) != \(fw.size)"])
        }
        let sha = sha256Hex([UInt8](data))
        guard sha == fw.sha else {
            throw NSError(domain: "FW", code: 2, userInfo: [NSLocalizedDescriptionKey: "SHA-256 不符"])
        }
        return [UInt8](data)
    }

    static func sha256Hex(_ bytes: [UInt8]) -> String {
        var digest = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
        var input = bytes
        input.withUnsafeMutableBytes { p in
            _ = CC_SHA256(p.baseAddress, CC_LONG(bytes.count), &digest)
        }
        return digest.map { String(format: "%02x", $0) }.joined()
    }
}

func hexBytes(_ s: String) -> [UInt8] {
    let clean = s.filter { $0.isHexDigit }
    guard clean.count % 2 == 0 else { return [] }
    var out: [UInt8] = []
    var i = clean.startIndex
    while i < clean.endIndex {
        let j = clean.index(i, offsetBy: 2)
        out.append(UInt8(clean[i..<j], radix: 16) ?? 0)
        i = j
    }
    return out
}

struct DisclaimerView: View {
    let onAccept: () -> Void
    var body: some View {
        VStack(spacing: 20) {
            Text("免责声明").font(.title2).bold()
            ScrollView {
                Text("""
                本工具用于技术研究与诊断，固件写入会影响车辆设备，存在变砖风险。
                请确认目标车型、固件版本与板号匹配后再写入。
                解锁限速上路可能违反当地法规，请仅在封闭场地做技术研究。
                使用本工具产生的任何后果由使用者自行承担。
                """)
                .font(.body)
            }
            .frame(height: 200)
            HStack {
                Button("我已了解，继续") { onAccept() }
                    .buttonStyle(.borderedProminent)
            }
        }
        .padding()
    }
}

struct DocumentPicker: UIViewControllerRepresentable {
    let onPick: (URL?) -> Void

    func makeUIViewController(context: Context) -> UIDocumentPickerViewController {
        let picker = UIDocumentPickerViewController(forOpeningContentTypes: [UTType.data], asCopy: true)
        picker.delegate = context.coordinator
        return picker
    }
    func updateUIViewController(_ uiViewController: UIDocumentPickerViewController, context: Context) {}
    func makeCoordinator() -> Coordinator { Coordinator(onPick: onPick) }

    class Coordinator: NSObject, UIDocumentPickerDelegate {
        let onPick: (URL?) -> Void
        init(onPick: @escaping (URL?) -> Void) { self.onPick = onPick }
        func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
            onPick(urls.first)
        }
        func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) { onPick(nil) }
    }
}
