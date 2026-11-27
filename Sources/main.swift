import UIKit
import WebKit
import LocalAuthentication
import Security

// MARK: - Keychain

enum Keychain {
    static func set(_ value: String, forKey key: String) {
        let data = Data(value.utf8)
        let q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "io.github.lyx3651.dshshell",
            kSecAttrAccount as String: key
        ]
        SecItemDelete(q as CFDictionary)
        var add = q
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        SecItemAdd(add as CFDictionary, nil)
    }

    static func get(_ key: String) -> String? {
        let q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "io.github.lyx3651.dshshell",
            kSecAttrAccount as String: key,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var out: AnyObject?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess,
              let data = out as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    static func delete(_ key: String) {
        let q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "io.github.lyx3651.dshshell",
            kSecAttrAccount as String: key
        ]
        SecItemDelete(q as CFDictionary)
    }
}

// MARK: - 配置

enum Config {
    static var base: String? {
        get { Keychain.get("base") }
        set { if let v = newValue { Keychain.set(v, forKey: "base") } else { Keychain.delete("base") } }
    }
    static var password: String? {
        get { Keychain.get("password") }
        set { if let v = newValue { Keychain.set(v, forKey: "password") } else { Keychain.delete("password") } }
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

// MARK: - 登录（拿网关 Cookie）

final class GatewayLogin: NSObject, URLSessionDataDelegate {

    private var done: ((Bool) -> Void)?
    private var session: URLSession!
    private var base: URL!
    private var cookies: [HTTPCookie] = []

    func run(base: URL, password: String, completion: @escaping (Bool) -> Void) {
        self.base = base
        self.done = completion
        self.cookies = []

        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 20
        session = URLSession(configuration: cfg, delegate: self, delegateQueue: nil)

        var req = URLRequest(url: base.appendingPathComponent("login"))
        req.httpMethod = "POST"
        req.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        let body = "password=" + (password.addingPercentEncoding(withAllowedCharacters: .alphanumerics) ?? "")
        req.httpBody = body.data(using: .utf8)
        session.dataTask(with: req).resume()
    }

    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        if let url = response.url {
            let found = HTTPCookie.cookies(withResponseHeaderFields: response.allHeaderFields as? [String: String] ?? [:], for: url)
            cookies.append(contentsOf: found)
        }
        completionHandler(nil) // 不跟随跳转，302 就够了
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        let status = (task.response as? HTTPURLResponse)?.statusCode ?? 0
        if let url = task.response?.url, cookies.isEmpty {
            let found = HTTPCookie.cookies(withResponseHeaderFields: (task.response as? HTTPURLResponse)?.allHeaderFields as? [String: String] ?? [:], for: url)
            cookies.append(contentsOf: found)
        }
        let ok = (status == 302 || status == 303 || status == 200) && !cookies.isEmpty
        persist(cookies) { _ in
            DispatchQueue.main.async { self.done?(ok) }
        }
    }

    private func persist(_ list: [HTTPCookie], completion: @escaping (Bool) -> Void) {
        guard !list.isEmpty else { completion(false); return }
        let store = WKWebsiteDataStore.default().httpCookieStore
        let group = DispatchGroup()
        for c in list {
            group.enter()
            store.setCookie(c) { group.leave() }
        }
        group.notify(queue: .main) { completion(true) }
    }
}

// MARK: - 启动闸门

final class LaunchViewController: UIViewController {

    private let logo = UILabel()
    private let hint = UILabel()
    private let spinner = UIActivityIndicatorView(style: .medium)

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = UIColor(red: 0.043, green: 0.047, blue: 0.063, alpha: 1)

        logo.text = "DSH"
        logo.font = UIFont.systemFont(ofSize: 40, weight: .bold)
        logo.textColor = .white
        logo.translatesAutoresizingMaskIntoConstraints = false

        hint.text = "正在验证…"
        hint.font = UIFont.systemFont(ofSize: 13)
        hint.textColor = UIColor(white: 0.55, alpha: 1)
        hint.translatesAutoresizingMaskIntoConstraints = false

        spinner.color = UIColor(white: 0.6, alpha: 1)
        spinner.translatesAutoresizingMaskIntoConstraints = false

        view.addSubview(logo)
        view.addSubview(spinner)
        view.addSubview(hint)

        NSLayoutConstraint.activate([
            logo.centerXAnchor.constraint(equalTo: view.centerXAnchor),
            logo.centerYAnchor.constraint(equalTo: view.centerYAnchor, constant: -20),
            spinner.centerXAnchor.constraint(equalTo: view.centerXAnchor),
            spinner.topAnchor.constraint(equalTo: logo.bottomAnchor, constant: 22),
            hint.centerXAnchor.constraint(equalTo: view.centerXAnchor),
            hint.topAnchor.constraint(equalTo: spinner.bottomAnchor, constant: 10)
        ])
    }

    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        spinner.startAnimating()
        start()
    }

    private func start() {
        guard let raw = Config.base, let url = Config.normalize(raw),
              let pw = Config.password, !pw.isEmpty else {
            showSetup(nil)
            return
        }
        hint.text = "用 Face ID 或 iPad 密码解锁"
        Gate.unlock(reason: "解锁 DSH") { ok in
            guard ok else { self.showSetup(nil); return }
            self.hint.text = "正在连接 \(url.host ?? "")…"
            GatewayLogin().run(base: url, password: pw) { success in
                if success {
                    self.showWeb(url)
                } else {
                    self.showSetup("网关登录失败，检查地址或密码")
                }
            }
        }
    }

    private func showWeb(_ url: URL) {
        guard let window = view.window else { return }
        let vc = WebViewController(base: url)
        UIView.transition(with: window, duration: 0.3, options: .transitionCrossDissolve, animations: {
            window.rootViewController = vc
        }, completion: nil)
    }

    private func showSetup(_ message: String?) {
        guard let window = view.window else { return }
        let vc = SetupViewController()
        vc.message = message
        UIView.transition(with: window, duration: 0.3, options: .transitionCrossDissolve, animations: {
            window.rootViewController = vc
        }, completion: nil)
    }
}

// MARK: - 首次配置

final class SetupViewController: UIViewController, UITextFieldDelegate {

    var message: String?

    private let field = UITextField()
    private let pwField = UITextField()
    private let button = UIButton(type: .system)
    private let hint = UILabel()
    private let errLabel = UILabel()

    override func viewDidLoad() {
        super.viewDidLoad()

        view.backgroundColor = UIColor(red: 0.043, green: 0.047, blue: 0.063, alpha: 1)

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
        field.delegate = self

        style(pwField, placeholder: "网关访问密码")
        pwField.isSecureTextEntry = true
        pwField.delegate = self

        button.setTitle("保存并连接", for: .normal)
        button.titleLabel?.font = UIFont.systemFont(ofSize: 16, weight: .semibold)
        button.setTitleColor(.white, for: .normal)
        button.backgroundColor = UIColor(red: 0.302, green: 0.420, blue: 0.996, alpha: 1)
        button.layer.cornerRadius = 12
        button.addTarget(self, action: #selector(connect), for: .touchUpInside)
        button.translatesAutoresizingMaskIntoConstraints = false

        errLabel.text = message
        errLabel.numberOfLines = 0
        errLabel.font = UIFont.systemFont(ofSize: 12)
        errLabel.textColor = UIColor(red: 1, green: 0.45, blue: 0.45, alpha: 1)
        errLabel.translatesAutoresizingMaskIntoConstraints = false

        hint.text = "地址填电脑上 start.js 打印的那个；密码在 gateway/gateway.log 里。\n两者都存在设备钥匙串，只在本机。"
        hint.numberOfLines = 0
        hint.font = UIFont.systemFont(ofSize: 12)
        hint.textColor = UIColor(white: 0.45, alpha: 1)
        hint.translatesAutoresizingMaskIntoConstraints = false

        [title, sub, field, pwField, button, errLabel, hint].forEach { view.addSubview($0) }

        let g = view.safeAreaLayoutGuide
        NSLayoutConstraint.activate([
            title.leadingAnchor.constraint(equalTo: g.leadingAnchor, constant: 24),
            title.topAnchor.constraint(equalTo: g.topAnchor, constant: 64),

            sub.leadingAnchor.constraint(equalTo: title.leadingAnchor),
            sub.topAnchor.constraint(equalTo: title.bottomAnchor, constant: 6),

            field.leadingAnchor.constraint(equalTo: g.leadingAnchor, constant: 24),
            field.trailingAnchor.constraint(equalTo: g.trailingAnchor, constant: -24),
            field.topAnchor.constraint(equalTo: sub.bottomAnchor, constant: 26),
            field.heightAnchor.constraint(equalToConstant: 48),

            pwField.leadingAnchor.constraint(equalTo: field.leadingAnchor),
            pwField.trailingAnchor.constraint(equalTo: field.trailingAnchor),
            pwField.topAnchor.constraint(equalTo: field.bottomAnchor, constant: 10),
            pwField.heightAnchor.constraint(equalToConstant: 48),

            button.leadingAnchor.constraint(equalTo: field.leadingAnchor),
            button.trailingAnchor.constraint(equalTo: field.trailingAnchor),
            button.topAnchor.constraint(equalTo: pwField.bottomAnchor, constant: 14),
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
        tf.placeholder = placeholder
        tf.textColor = .white
        tf.backgroundColor = UIColor(red: 0.11, green: 0.12, blue: 0.15, alpha: 1)
        tf.layer.cornerRadius = 12
        tf.layer.borderWidth = 1
        tf.layer.borderColor = UIColor(white: 1, alpha: 0.10).cgColor
        tf.font = UIFont.systemFont(ofSize: 15)
        tf.leftView = UIView(frame: CGRect(x: 0, y: 0, width: 12, height: 1))
        tf.leftViewMode = .always
        tf.translatesAutoresizingMaskIntoConstraints = false
    }

    func textFieldShouldReturn(_ textField: UITextField) -> Bool {
        if textField === field { pwField.becomeFirstResponder() } else { connect() }
        return true
    }

    @objc private func connect() {
        guard let url = Config.normalize(field.text ?? "") else {
            show("地址不对，像 http://192.168.1.20:3081 这样填")
            return
        }
        let pw = (pwField.text ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        guard !pw.isEmpty else {
            show("密码不能为空")
            return
        }
        field.resignFirstResponder()
        pwField.resignFirstResponder()
        button.isEnabled = false
        button.setTitle("连接中…", for: .normal)

        GatewayLogin().run(base: url, password: pw) { ok in
            self.button.isEnabled = true
            self.button.setTitle("保存并连接", for: .normal)
            guard ok else {
                self.show("登录失败：地址或密码不对，确认电脑上的服务还在跑")
                return
            }
            Config.base = url.absoluteString
            Config.password = pw
            guard let window = self.view.window else { return }
            UIView.transition(with: window, duration: 0.3, options: .transitionCrossDissolve, animations: {
                window.rootViewController = WebViewController(base: url)
            }, completion: nil)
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
        view.backgroundColor = UIColor(red: 0.043, green: 0.047, blue: 0.063, alpha: 1)

        let cfg = WKWebViewConfiguration()
        cfg.allowsInlineMediaPlayback = true
        cfg.mediaTypesRequiringUserActionForPlayback = []
        if #available(iOS 14.0, *) {
            cfg.defaultWebpagePreferences.allowsContentJavaScript = true
        }

        webView = WKWebView(frame: .zero, configuration: cfg)
        webView.navigationDelegate = self
        webView.uiDelegate = self
        webView.allowsBackForwardNavigationGestures = false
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

    private func load() {
        var comps = URLComponents(url: base, resolvingAgainstBaseURL: false)
        comps?.path = "/m"
        comps?.query = nil
        guard let u = comps?.url else { return }
        spinner.startAnimating()
        webView.load(URLRequest(url: u, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 30))
    }

    @objc private func reload() {
        webView.reload()
    }

    @objc private func menu() {
        let sheet = UIAlertController(title: base.absoluteString, message: nil, preferredStyle: .actionSheet)
        sheet.addAction(UIAlertAction(title: "刷新", style: .default, handler: { _ in self.webView.reload() }))
        sheet.addAction(UIAlertAction(title: "回到首页", style: .default, handler: { _ in self.load() }))
        sheet.addAction(UIAlertAction(title: "重新验证身份", style: .default, handler: { _ in
            Gate.unlock(reason: "解锁 DSH") { ok in
                if !ok { self.dismiss(animated: true, completion: nil) }
            }
        }))
        sheet.addAction(UIAlertAction(title: "重新设置地址与密码", style: .destructive, handler: { _ in
            Config.base = nil
            Config.password = nil
            guard let window = self.view.window else { return }
            UIView.transition(with: window, duration: 0.25, options: .transitionCrossDissolve, animations: {
                window.rootViewController = SetupViewController()
            }, completion: nil)
        }))
        sheet.addAction(UIAlertAction(title: "取消", style: .cancel, handler: nil))
        if let pop = sheet.popoverPresentationController {
            pop.sourceView = gear
            pop.sourceRect = gear.bounds
        }
        present(sheet, animated: true, completion: nil)
    }

    // MARK: WKNavigationDelegate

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
        if n.code == NSURLErrorCancelled { return }
        let a = UIAlertController(title: "连不上",
                                  message: "打开 \(base.absoluteString) 失败：\(n.localizedDescription)\n\n确认电脑上的 start.js 还在跑。",
                                  preferredStyle: .alert)
        a.addAction(UIAlertAction(title: "重试", style: .default, handler: { _ in self.load() }))
        a.addAction(UIAlertAction(title: "取消", style: .cancel, handler: nil))
        present(a, animated: true, completion: nil)
    }

    // MARK: WKUIDelegate

    func webView(_ webView: WKWebView, createWebViewWith configuration: WKWebViewConfiguration,
                 for navigationAction: WKNavigationAction, windowFeatures: WKWindowFeatures) -> WKWebView? {
        if navigationAction.targetFrame == nil, let u = navigationAction.request.url {
            webView.load(URLRequest(url: u))
        }
        return nil
    }
}

// MARK: - 入口

final class AppDelegate: UIResponder, UIApplicationDelegate {
    var window: UIWindow?

    func application(_ application: UIApplication,
                     didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil) -> Bool {
        let w = UIWindow(frame: UIScreen.main.bounds)
        w.backgroundColor = UIColor(red: 0.043, green: 0.047, blue: 0.063, alpha: 1)

        if Config.base == nil || Config.password == nil {
            w.rootViewController = SetupViewController()
        } else {
            w.rootViewController = LaunchViewController()
        }
        window = w
        w.makeKeyAndVisible()
        return true
    }
}

UIApplicationMain(CommandLine.argc, CommandLine.unsafeArgv, nil, NSStringFromClass(AppDelegate.self))
