import UIKit
import WebKit
import LocalAuthentication
import Security

// MARK: - 外观常量

enum Theme {
    static let background = UIColor(red: 0.043, green: 0.047, blue: 0.063, alpha: 1)
    static let accent = UIColor(red: 0.302, green: 0.420, blue: 0.996, alpha: 1)
    static let error = UIColor(red: 1, green: 0.45, blue: 0.45, alpha: 1)

    /// 统一的根控制器切换（淡入淡出）
    static func setRoot(_ vc: UIViewController, in window: UIWindow?, duration: TimeInterval = 0.3) {
        guard let window = window else { return }
        UIView.transition(with: window, duration: duration, options: .transitionCrossDissolve, animations: {
            window.rootViewController = vc
        }, completion: { _ in PrivacyShield.shared.bringToFront() })
    }
}

// MARK: - Keychain

enum Keychain {
    private static let service = "io.github.lyx3651.dshshell"

    private static func query(_ key: String) -> [String: Any] {
        return [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: key
        ]
    }

    static func set(_ value: String, forKey key: String) {
        let data = Data(value.utf8)
        let q = query(key)
        let attrs: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        ]
        // 先尝试原地更新，不存在再新增，避免“删了但没加上”的空窗
        let status = SecItemUpdate(q as CFDictionary, attrs as CFDictionary)
        if status == errSecItemNotFound {
            var add = q
            attrs.forEach { add[$0.key] = $0.value }
            SecItemAdd(add as CFDictionary, nil)
        }
    }

    static func get(_ key: String) -> String? {
        var q = query(key)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: AnyObject?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess,
              let data = out as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    static func delete(_ key: String) {
        SecItemDelete(query(key) as CFDictionary)
    }
}

// MARK: - 配置

enum Config {
    static var base: String? {
        get { Keychain.get("base") }
        set { if let v = newValue { Keychain.set(v, forKey: "base") } else { Keychain.delete("base") } }
    }
    static var baseURL: URL? {
        guard let raw = base else { return nil }
        return normalize(raw)
    }
    static func normalize(_ raw: String) -> URL? {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.isEmpty { return nil }
        if !s.lowercased().hasPrefix("http://") && !s.lowercased().hasPrefix("https://") {
            s = "http://" + s
        }
        while s.hasSuffix("/") { s.removeLast() }
        guard let u = URL(string: s), let host = u.host, !host.isEmpty else { return nil }
        return u
    }
    /// 在网关根地址上拼一个站内路径（只接受以单个 / 开头的相对路径）
    static func url(_ base: URL, path: String) -> URL? {
        guard path.hasPrefix("/"), !path.hasPrefix("//") else { return nil }
        // iOS 14 的 URL(string:) 遇到中文/空格会返回 nil，此时再做一次百分号编码
        // （next 参数是从 queryItems 取出的，已经解码过，所以只编码一次是对的）
        if let u = URL(string: path, relativeTo: base)?.absoluteURL { return u }
        var allowed = CharacterSet.urlPathAllowed
        allowed.formUnion(.urlQueryAllowed)
        guard let enc = path.addingPercentEncoding(withAllowedCharacters: allowed) else { return nil }
        return URL(string: enc, relativeTo: base)?.absoluteURL
    }
    static func sameOrigin(_ a: URL, _ b: URL) -> Bool {
        return a.scheme?.lowercased() == b.scheme?.lowercased()
            && a.host?.lowercased() == b.host?.lowercased()
            && (a.port ?? defaultPort(a)) == (b.port ?? defaultPort(b))
    }
    private static func defaultPort(_ u: URL) -> Int {
        return u.scheme?.lowercased() == "https" ? 443 : 80
    }
}

// MARK: - 生物识别 / 设备密码

enum Gate {
    /// Face ID / Touch ID / 设备密码，任一通过即可。
    static func unlock(reason: String, done: @escaping (Bool) -> Void) {
        let ctx = LAContext()
        ctx.localizedFallbackTitle = "用 iPad 密码"
        ctx.localizedCancelTitle = "取消"
        var err: NSError?
        guard ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: &err) else {
            // 没设密码的设备不拦
            done(true)
            return
        }
        ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { ok, _ in
            DispatchQueue.main.async { done(ok) }
        }
    }
}

// MARK: - 探测网关（首次配置时确认地址对不对）

enum Probe {
    /// 访问 /healthz，期望 200 + "ok"。成功回调 nil，失败回调给用户看的原因。
    static func check(base: URL, completion: @escaping (String?) -> Void) {
        guard let u = Config.url(base, path: "/healthz") else {
            completion("地址不对，像 http://192.168.1.20:3081 这样填")
            return
        }
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 10
        let session = URLSession(configuration: cfg)
        session.dataTask(with: u) { data, resp, err in
            let msg: String?
            let code = (resp as? HTTPURLResponse)?.statusCode ?? 0
            let body = data.flatMap { String(data: $0, encoding: .utf8) }?
                .trimmingCharacters(in: .whitespacesAndNewlines)
            if let err = err {
                msg = "连不上网关：\(err.localizedDescription)\n确认地址正确、电脑上的 start.js 还在跑、iPad 和电脑在同一网络。"
            } else if code == 200 && body == "ok" {
                msg = nil
            } else {
                msg = "网关返回了意外的响应（HTTP \(code)），确认地址指向的是 DSH 网关。"
            }
            DispatchQueue.main.async { completion(msg) }
        }.resume()
        session.finishTasksAndInvalidate()
    }
}

// MARK: - 隐私遮罩 / 回前台重新上锁

final class PrivacyShield {
    static let shared = PrivacyShield()

    /// 在后台待满这么久，回来就要重新验证
    private let relockAfter: TimeInterval = 60

    weak var window: UIWindow?
    private var cover: UIView?
    private var unlockButton: UIButton?
    private var locked = false
    private var unlocking = false
    private var backgroundedAt: Date?
    private var observers: [NSObjectProtocol] = []

    func install(on window: UIWindow) {
        self.window = window
        guard observers.isEmpty else { return }
        let nc = NotificationCenter.default
        observers = [
            nc.addObserver(forName: UIApplication.willResignActiveNotification, object: nil, queue: .main) { [weak self] _ in
                self?.willResignActive()
            },
            nc.addObserver(forName: UIApplication.didEnterBackgroundNotification, object: nil, queue: .main) { [weak self] _ in
                self?.backgroundedAt = Date()
            },
            nc.addObserver(forName: UIApplication.didBecomeActiveNotification, object: nil, queue: .main) { [weak self] _ in
                self?.didBecomeActive()
            }
        ]
    }

    /// 只有进了网页才需要遮罩和重新上锁
    private var isProtected: Bool {
        return window?.rootViewController is WebViewController
    }

    private func willResignActive() {
        // 系统的 Face ID 弹窗也会触发 resignActive，解锁过程中不要动遮罩
        guard !unlocking, isProtected else { return }
        showCover(withButton: false)
    }

    private func didBecomeActive() {
        let away = backgroundedAt.map { Date().timeIntervalSince($0) } ?? 0
        backgroundedAt = nil
        if locked || unlocking { return }
        guard isProtected else { hideCover(); return }
        if away >= relockAfter {
            lock()
        } else {
            hideCover()
        }
    }

    /// 立即上锁并弹出验证；取消后留在锁屏，点“解锁”可再试
    func lock() {
        locked = true
        showCover(withButton: false)
        promptUnlock()
    }

    private func promptUnlock() {
        guard !unlocking else { return }
        unlocking = true
        unlockButton?.isHidden = true
        Gate.unlock(reason: "解锁 DSH") { [weak self] ok in
            guard let self = self else { return }
            self.unlocking = false
            if ok {
                self.locked = false
                self.hideCover()
            } else {
                self.showCover(withButton: true)
            }
        }
    }

    func bringToFront() {
        if let c = cover { window?.bringSubviewToFront(c) }
    }

    private func showCover(withButton: Bool) {
        guard let window = window else { return }
        if cover == nil {
            let v = UIView(frame: window.bounds)
            v.autoresizingMask = [.flexibleWidth, .flexibleHeight]
            v.backgroundColor = Theme.background

            let logo = UILabel()
            logo.text = "DSH"
            logo.font = UIFont.systemFont(ofSize: 40, weight: .bold)
            logo.textColor = .white
            logo.translatesAutoresizingMaskIntoConstraints = false

            let btn = UIButton(type: .system)
            btn.setTitle("解锁", for: .normal)
            btn.titleLabel?.font = UIFont.systemFont(ofSize: 16, weight: .semibold)
            btn.setTitleColor(.white, for: .normal)
            btn.backgroundColor = Theme.accent
            btn.layer.cornerRadius = 12
            btn.contentEdgeInsets = UIEdgeInsets(top: 10, left: 28, bottom: 10, right: 28)
            btn.translatesAutoresizingMaskIntoConstraints = false
            btn.addAction(UIAction { [weak self] _ in self?.promptUnlock() }, for: .touchUpInside)

            v.addSubview(logo)
            v.addSubview(btn)
            NSLayoutConstraint.activate([
                logo.centerXAnchor.constraint(equalTo: v.centerXAnchor),
                logo.centerYAnchor.constraint(equalTo: v.centerYAnchor, constant: -20),
                btn.centerXAnchor.constraint(equalTo: v.centerXAnchor),
                btn.topAnchor.constraint(equalTo: logo.bottomAnchor, constant: 24)
            ])
            cover = v
            unlockButton = btn
        }
        if let c = cover, c.superview == nil {
            c.frame = window.bounds
            window.addSubview(c)
        }
        bringToFront()
        unlockButton?.isHidden = !withButton
    }

    private func hideCover() {
        cover?.removeFromSuperview()
    }
}

// MARK: - 启动闸门

final class LaunchViewController: UIViewController {

    private let logo = UILabel()
    private let hint = UILabel()
    private let spinner = UIActivityIndicatorView(style: .medium)
    private let retryButton = UIButton(type: .system)
    private let setupButton = UIButton(type: .system)
    private var started = false

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = Theme.background

        logo.text = "DSH"
        logo.font = UIFont.systemFont(ofSize: 40, weight: .bold)
        logo.textColor = .white
        logo.translatesAutoresizingMaskIntoConstraints = false

        hint.text = "正在验证…"
        hint.font = UIFont.systemFont(ofSize: 13)
        hint.textColor = UIColor(white: 0.55, alpha: 1)
        hint.numberOfLines = 0
        hint.textAlignment = .center
        hint.translatesAutoresizingMaskIntoConstraints = false

        spinner.color = UIColor(white: 0.6, alpha: 1)
        spinner.hidesWhenStopped = true
        spinner.translatesAutoresizingMaskIntoConstraints = false

        retryButton.setTitle("重试", for: .normal)
        retryButton.titleLabel?.font = UIFont.systemFont(ofSize: 16, weight: .semibold)
        retryButton.setTitleColor(.white, for: .normal)
        retryButton.backgroundColor = Theme.accent
        retryButton.layer.cornerRadius = 12
        retryButton.contentEdgeInsets = UIEdgeInsets(top: 10, left: 28, bottom: 10, right: 28)
        retryButton.addTarget(self, action: #selector(retry), for: .touchUpInside)
        retryButton.translatesAutoresizingMaskIntoConstraints = false

        setupButton.setTitle("修改网关地址", for: .normal)
        setupButton.titleLabel?.font = UIFont.systemFont(ofSize: 14)
        setupButton.setTitleColor(UIColor(white: 0.7, alpha: 1), for: .normal)
        setupButton.addTarget(self, action: #selector(openSetup), for: .touchUpInside)
        setupButton.translatesAutoresizingMaskIntoConstraints = false

        [logo, spinner, hint, retryButton, setupButton].forEach { view.addSubview($0) }
        setButtons(hidden: true)

        NSLayoutConstraint.activate([
            logo.centerXAnchor.constraint(equalTo: view.centerXAnchor),
            logo.centerYAnchor.constraint(equalTo: view.centerYAnchor, constant: -40),
            spinner.centerXAnchor.constraint(equalTo: view.centerXAnchor),
            spinner.topAnchor.constraint(equalTo: logo.bottomAnchor, constant: 22),
            hint.centerXAnchor.constraint(equalTo: view.centerXAnchor),
            hint.topAnchor.constraint(equalTo: spinner.bottomAnchor, constant: 10),
            hint.widthAnchor.constraint(lessThanOrEqualToConstant: 420),
            hint.leadingAnchor.constraint(greaterThanOrEqualTo: view.leadingAnchor, constant: 24),
            retryButton.centerXAnchor.constraint(equalTo: view.centerXAnchor),
            retryButton.topAnchor.constraint(equalTo: hint.bottomAnchor, constant: 20),
            setupButton.centerXAnchor.constraint(equalTo: view.centerXAnchor),
            setupButton.topAnchor.constraint(equalTo: retryButton.bottomAnchor, constant: 12)
        ])
    }

    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        guard !started else { return }
        started = true
        start()
    }

    private func setButtons(hidden: Bool) {
        retryButton.isHidden = hidden
        setupButton.isHidden = hidden
    }

    private func fail(_ text: String) {
        spinner.stopAnimating()
        hint.text = text
        setButtons(hidden: false)
    }

    @objc private func retry() { start() }

    @objc private func openSetup() {
        Theme.setRoot(SetupViewController(), in: view.window)
    }

    private func start() {
        guard let url = Config.baseURL else {
            openSetup()
            return
        }
        setButtons(hidden: true)
        spinner.startAnimating()
        hint.text = "用 Face ID 或 iPad 密码解锁"
        Gate.unlock(reason: "解锁 DSH") { ok in
            // 取消验证不再直接踢回设置页，留在这里可以重试
            guard ok else { self.fail("未解锁"); return }
            Theme.setRoot(WebViewController(base: url), in: self.view.window)
        }
    }
}

// MARK: - 首次配置

final class SetupViewController: UIViewController, UITextFieldDelegate {

    var message: String?

    private let field = UITextField()
    private let button = UIButton(type: .system)
    private let hint = UILabel()
    private let errLabel = UILabel()

    override func viewDidLoad() {
        super.viewDidLoad()

        view.backgroundColor = Theme.background

        let title = UILabel()
        title.text = "DSH"
        title.font = UIFont.systemFont(ofSize: 34, weight: .bold)
        title.textColor = .white
        title.translatesAutoresizingMaskIntoConstraints = false

        let sub = UILabel()
        sub.text = "连一次，之后用 Face ID 或 iPad 密码解锁"
        sub.font = UIFont.systemFont(ofSize: 14)
        sub.textColor = UIColor(white: 0.62, alpha: 1)
        sub.translatesAutoresizingMaskIntoConstraints = false

        style(field, placeholder: "http://192.168.1.20:3081")
        field.text = Config.base
        field.keyboardType = .URL
        field.autocapitalizationType = .none
        field.autocorrectionType = .no
        field.textContentType = .URL
        field.returnKeyType = .go
        field.delegate = self

        button.setTitle("保存并连接", for: .normal)
        button.titleLabel?.font = UIFont.systemFont(ofSize: 16, weight: .semibold)
        button.setTitleColor(.white, for: .normal)
        button.backgroundColor = Theme.accent
        button.layer.cornerRadius = 12
        button.addTarget(self, action: #selector(connect), for: .touchUpInside)
        button.translatesAutoresizingMaskIntoConstraints = false

        errLabel.text = message
        errLabel.numberOfLines = 0
        errLabel.font = UIFont.systemFont(ofSize: 12)
        errLabel.textColor = Theme.error
        errLabel.translatesAutoresizingMaskIntoConstraints = false

        hint.text = "地址填电脑上 start.js 打印的那个，只存在本机钥匙串里。\n网关没有访问密码，只在可信网络（家里 Wi-Fi / Tailscale）里用。"
        hint.numberOfLines = 0
        hint.font = UIFont.systemFont(ofSize: 12)
        hint.textColor = UIColor(white: 0.45, alpha: 1)
        hint.translatesAutoresizingMaskIntoConstraints = false

        [title, sub, field, button, errLabel, hint].forEach { view.addSubview($0) }

        let g = view.safeAreaLayoutGuide
        // iPad 横屏时输入框别拉满整屏
        let maxWidth = field.widthAnchor.constraint(lessThanOrEqualToConstant: 520)
        let fill = field.widthAnchor.constraint(equalTo: g.widthAnchor, constant: -48)
        fill.priority = .defaultHigh
        NSLayoutConstraint.activate([
            maxWidth, fill,
            field.centerXAnchor.constraint(equalTo: g.centerXAnchor),
            field.topAnchor.constraint(equalTo: sub.bottomAnchor, constant: 26),
            field.heightAnchor.constraint(equalToConstant: 48),

            title.leadingAnchor.constraint(equalTo: field.leadingAnchor),
            title.topAnchor.constraint(equalTo: g.topAnchor, constant: 64),

            sub.leadingAnchor.constraint(equalTo: title.leadingAnchor),
            sub.topAnchor.constraint(equalTo: title.bottomAnchor, constant: 6),

            button.leadingAnchor.constraint(equalTo: field.leadingAnchor),
            button.trailingAnchor.constraint(equalTo: field.trailingAnchor),
            button.topAnchor.constraint(equalTo: field.bottomAnchor, constant: 14),
            button.heightAnchor.constraint(equalToConstant: 48),

            errLabel.leadingAnchor.constraint(equalTo: field.leadingAnchor),
            errLabel.trailingAnchor.constraint(equalTo: field.trailingAnchor),
            errLabel.topAnchor.constraint(equalTo: button.bottomAnchor, constant: 12),

            hint.leadingAnchor.constraint(equalTo: field.leadingAnchor),
            hint.trailingAnchor.constraint(equalTo: field.trailingAnchor),
            hint.topAnchor.constraint(equalTo: errLabel.bottomAnchor, constant: 14)
        ])
    }

    private func style(_ tf: UITextField, placeholder: String) {
        tf.attributedPlaceholder = NSAttributedString(string: placeholder,
                                                      attributes: [.foregroundColor: UIColor(white: 0.45, alpha: 1)])
        tf.textColor = .white
        tf.tintColor = Theme.accent
        tf.keyboardAppearance = .dark
        tf.backgroundColor = UIColor(red: 0.11, green: 0.12, blue: 0.15, alpha: 1)
        tf.layer.cornerRadius = 12
        tf.layer.borderWidth = 1
        tf.layer.borderColor = UIColor(white: 1, alpha: 0.10).cgColor
        tf.font = UIFont.systemFont(ofSize: 15)
        tf.leftView = UIView(frame: CGRect(x: 0, y: 0, width: 12, height: 1))
        tf.leftViewMode = .always
        tf.clearButtonMode = .whileEditing
        tf.translatesAutoresizingMaskIntoConstraints = false
    }

    func textFieldShouldReturn(_ textField: UITextField) -> Bool {
        connect()
        return true
    }

    @objc private func connect() {
        guard button.isEnabled else { return }
        guard let url = Config.normalize(field.text ?? "") else {
            show("地址不对，像 http://192.168.1.20:3081 这样填")
            return
        }
        view.endEditing(true)
        show("")
        button.isEnabled = false
        button.setTitle("连接中…", for: .normal)

        Probe.check(base: url) { problem in
            self.button.isEnabled = true
            self.button.setTitle("保存并连接", for: .normal)
            if let problem = problem {
                self.show(problem)
                return
            }
            Config.base = url.absoluteString
            Theme.setRoot(WebViewController(base: url), in: self.view.window)
        }
    }

    private func show(_ text: String) {
        errLabel.text = text
    }
}

// MARK: - 网页容器

final class WebViewController: UIViewController, WKNavigationDelegate, WKUIDelegate {

    private let base: URL
    private var webView: WKWebView!
    private let spinner = UIActivityIndicatorView(style: .medium)
    private var gear: UIButton!

    init(base: URL) {
        self.base = base
        super.init(nibName: nil, bundle: nil)
    }

    required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = Theme.background

        let cfg = WKWebViewConfiguration()
        cfg.allowsInlineMediaPlayback = true
        cfg.mediaTypesRequiringUserActionForPlayback = []
        cfg.defaultWebpagePreferences.allowsContentJavaScript = true

        webView = WKWebView(frame: .zero, configuration: cfg)
        webView.navigationDelegate = self
        webView.uiDelegate = self
        webView.allowsBackForwardNavigationGestures = false
        webView.allowsLinkPreview = false
        webView.scrollView.contentInsetAdjustmentBehavior = .never
        webView.translatesAutoresizingMaskIntoConstraints = false
        webView.isOpaque = false
        webView.backgroundColor = .clear
        webView.scrollView.backgroundColor = .clear

        let rc = UIRefreshControl()
        rc.tintColor = UIColor(white: 0.7, alpha: 1)
        rc.addTarget(self, action: #selector(reload), for: .valueChanged)
        webView.scrollView.refreshControl = rc

        view.addSubview(webView)

        spinner.color = UIColor(white: 0.7, alpha: 1)
        spinner.hidesWhenStopped = true
        spinner.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(spinner)

        gear = UIButton(type: .system)
        gear.setImage(UIImage(systemName: "gearshape.fill"), for: .normal)
        gear.tintColor = UIColor(white: 0.85, alpha: 1)
        gear.backgroundColor = UIColor(white: 0, alpha: 0.38)
        gear.layer.cornerRadius = 18
        gear.addTarget(self, action: #selector(menu), for: .touchUpInside)
        gear.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(gear)

        let g = view.safeAreaLayoutGuide
        NSLayoutConstraint.activate([
            webView.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            webView.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            webView.topAnchor.constraint(equalTo: view.topAnchor),
            webView.bottomAnchor.constraint(equalTo: view.bottomAnchor),

            spinner.centerXAnchor.constraint(equalTo: view.centerXAnchor),
            spinner.centerYAnchor.constraint(equalTo: view.centerYAnchor),

            gear.widthAnchor.constraint(equalToConstant: 36),
            gear.heightAnchor.constraint(equalToConstant: 36),
            gear.trailingAnchor.constraint(equalTo: g.trailingAnchor, constant: -10),
            gear.topAnchor.constraint(equalTo: g.topAnchor, constant: 8)
        ])

        load()
    }

    private func load(path: String = "/m") {
        guard let u = Config.url(base, path: path) ?? Config.url(base, path: "/m") else { return }
        spinner.startAnimating()
        webView.load(URLRequest(url: u, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 30))
    }

    @objc private func reload() {
        if webView.url == nil { load() } else { webView.reload() }
    }

    private func present(alert: UIAlertController) {
        // 已经有弹窗时不叠加，避免 “already presenting” 警告
        guard presentedViewController == nil else { return }
        present(alert, animated: true, completion: nil)
    }

    @objc private func menu() {
        let sheet = UIAlertController(title: base.absoluteString, message: nil, preferredStyle: .actionSheet)
        sheet.addAction(UIAlertAction(title: "刷新", style: .default, handler: { _ in self.reload() }))
        sheet.addAction(UIAlertAction(title: "回到首页", style: .default, handler: { _ in self.load() }))
        sheet.addAction(UIAlertAction(title: "立即锁定", style: .default, handler: { _ in
            PrivacyShield.shared.lock()
        }))
        sheet.addAction(UIAlertAction(title: "修改网关地址", style: .default, handler: { _ in
            Theme.setRoot(SetupViewController(), in: self.view.window, duration: 0.25)
        }))
        sheet.addAction(UIAlertAction(title: "取消", style: .cancel, handler: nil))
        if let pop = sheet.popoverPresentationController {
            pop.sourceView = gear
            pop.sourceRect = gear.bounds
        }
        present(alert: sheet)
    }

    // MARK: WKNavigationDelegate

    func webView(_ webView: WKWebView, decidePolicyFor navigationAction: WKNavigationAction,
                 decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        guard let url = navigationAction.request.url else { decisionHandler(.allow); return }
        let scheme = url.scheme?.lowercased() ?? ""

        if scheme == "about" || scheme == "blob" || scheme == "data" {
            decisionHandler(.allow)
            return
        }
        let isMainFrame = navigationAction.targetFrame?.isMainFrame ?? true
        // 站外链接 / tel: / mailto: 等交给系统（Safari 等），不在壳里打开；站外 iframe 照常加载
        if !Config.sameOrigin(url, base) {
            if !isMainFrame && (scheme == "http" || scheme == "https") {
                decisionHandler(.allow)
                return
            }
            decisionHandler(.cancel)
            UIApplication.shared.open(url, options: [:], completionHandler: nil)
            return
        }
        decisionHandler(.allow)
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        spinner.stopAnimating()
        webView.scrollView.refreshControl?.endRefreshing()
    }

    func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
        spinner.stopAnimating()
        webView.scrollView.refreshControl?.endRefreshing()
    }

    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
        spinner.stopAnimating()
        webView.scrollView.refreshControl?.endRefreshing()
        let n = error as NSError
        // 取消（含我们自己拦下的导航）和 “Frame load interrupted” 都不算失败
        if n.code == NSURLErrorCancelled || (n.domain == "WebKitErrorDomain" && n.code == 102) { return }
        let a = UIAlertController(title: "连不上",
                                  message: "打开 \(base.absoluteString) 失败：\(n.localizedDescription)\n\n确认电脑上的 start.js 还在跑。",
                                  preferredStyle: .alert)
        a.addAction(UIAlertAction(title: "重试", style: .default, handler: { _ in self.load() }))
        a.addAction(UIAlertAction(title: "取消", style: .cancel, handler: nil))
        present(alert: a)
    }

    /// 后台久了 WebContent 进程可能被系统回收，页面会变白；自动重新加载
    func webViewWebContentProcessDidTerminate(_ webView: WKWebView) {
        load()
    }

    // MARK: WKUIDelegate

    func webView(_ webView: WKWebView, createWebViewWith configuration: WKWebViewConfiguration,
                 for navigationAction: WKNavigationAction, windowFeatures: WKWindowFeatures) -> WKWebView? {
        // target=_blank：站内链接就地打开，站外交给 Safari
        if navigationAction.targetFrame == nil, let u = navigationAction.request.url {
            if Config.sameOrigin(u, base) {
                webView.load(URLRequest(url: u))
            } else {
                UIApplication.shared.open(u, options: [:], completionHandler: nil)
            }
        }
        return nil
    }

    func webView(_ webView: WKWebView, runJavaScriptAlertPanelWithMessage message: String,
                 initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping () -> Void) {
        let a = UIAlertController(title: nil, message: message, preferredStyle: .alert)
        a.addAction(UIAlertAction(title: "好", style: .default, handler: { _ in completionHandler() }))
        if presentedViewController == nil { present(a, animated: true, completion: nil) } else { completionHandler() }
    }

    func webView(_ webView: WKWebView, runJavaScriptConfirmPanelWithMessage message: String,
                 initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping (Bool) -> Void) {
        let a = UIAlertController(title: nil, message: message, preferredStyle: .alert)
        a.addAction(UIAlertAction(title: "取消", style: .cancel, handler: { _ in completionHandler(false) }))
        a.addAction(UIAlertAction(title: "确定", style: .default, handler: { _ in completionHandler(true) }))
        if presentedViewController == nil { present(a, animated: true, completion: nil) } else { completionHandler(false) }
    }
}

// MARK: - 入口

final class AppDelegate: UIResponder, UIApplicationDelegate {
    var window: UIWindow?

    func application(_ application: UIApplication,
                     didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil) -> Bool {
        let w = UIWindow(frame: UIScreen.main.bounds)
        w.backgroundColor = Theme.background

        // 旧版存过网关密码，现在用不上了，清掉
        Keychain.delete("password")

        if Config.baseURL == nil {
            w.rootViewController = SetupViewController()
        } else {
            w.rootViewController = LaunchViewController()
        }
        window = w
        w.makeKeyAndVisible()
        PrivacyShield.shared.install(on: w)
        return true
    }
}

UIApplicationMain(CommandLine.argc, CommandLine.unsafeArgv, nil, NSStringFromClass(AppDelegate.self))
