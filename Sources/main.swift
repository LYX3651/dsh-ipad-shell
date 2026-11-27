import UIKit
import WebKit

// MARK: - 存储

final class Store {
    static let key = "dsh.server.base"
    static var base: String? {
        get { UserDefaults.standard.string(forKey: key) }
        set {
            if let v = newValue { UserDefaults.standard.set(v, forKey: key) }
            else { UserDefaults.standard.removeObject(forKey: key) }
        }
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

// MARK: - 首次配置

final class SetupViewController: UIViewController, UITextFieldDelegate {

    private let field = UITextField()
    private let button = UIButton(type: .system)
    private let hint = UILabel()

    override func viewDidLoad() {
        super.viewDidLoad()

        view.backgroundColor = UIColor(red: 0.082, green: 0.082, blue: 0.090, alpha: 1)

        let title = UILabel()
        title.text = "DSH"
        title.font = UIFont.systemFont(ofSize: 34, weight: .bold)
        title.textColor = .white
        title.translatesAutoresizingMaskIntoConstraints = false

        let sub = UILabel()
        sub.text = "填电脑上运行着的网关地址"
        sub.font = UIFont.systemFont(ofSize: 14)
        sub.textColor = UIColor(white: 0.62, alpha: 1)
        sub.translatesAutoresizingMaskIntoConstraints = false

        field.placeholder = "http://192.168.1.20:3081"
        field.text = Store.base
        field.textColor = .white
        field.backgroundColor = UIColor(red: 0.137, green: 0.137, blue: 0.141, alpha: 1)
        field.layer.cornerRadius = 12
        field.layer.borderWidth = 1
        field.layer.borderColor = UIColor(white: 1, alpha: 0.10).cgColor
        field.font = UIFont.monospacedSystemFont(ofSize: 15, weight: .regular)
        field.keyboardType = .URL
        field.autocapitalizationType = .none
        field.autocorrectionType = .no
        field.spellCheckingType = .no
        field.returnKeyType = .go
        field.delegate = self
        field.leftView = UIView(frame: CGRect(x: 0, y: 0, width: 12, height: 1))
        field.leftViewMode = .always
        field.translatesAutoresizingMaskIntoConstraints = false

        button.setTitle("连接", for: .normal)
        button.titleLabel?.font = UIFont.systemFont(ofSize: 16, weight: .semibold)
        button.setTitleColor(.white, for: .normal)
        button.backgroundColor = UIColor(red: 0.302, green: 0.420, blue: 0.996, alpha: 1)
        button.layer.cornerRadius = 12
        button.addTarget(self, action: #selector(connect), for: .touchUpInside)
        button.translatesAutoresizingMaskIntoConstraints = false

        hint.text = "同一 Wi-Fi 填电脑的局域网地址；在外面填隧道地址（https://…）。\n地址末尾不用带 /m，应用会自动加。"
        hint.numberOfLines = 0
        hint.font = UIFont.systemFont(ofSize: 12)
        hint.textColor = UIColor(white: 0.48, alpha: 1)
        hint.translatesAutoresizingMaskIntoConstraints = false

        view.addSubview(title)
        view.addSubview(sub)
        view.addSubview(field)
        view.addSubview(button)
        view.addSubview(hint)

        let g = view.safeAreaLayoutGuide
        NSLayoutConstraint.activate([
            title.leadingAnchor.constraint(equalTo: g.leadingAnchor, constant: 24),
            title.topAnchor.constraint(equalTo: g.topAnchor, constant: 72),

            sub.leadingAnchor.constraint(equalTo: title.leadingAnchor),
            sub.topAnchor.constraint(equalTo: title.bottomAnchor, constant: 6),

            field.leadingAnchor.constraint(equalTo: g.leadingAnchor, constant: 24),
            field.trailingAnchor.constraint(equalTo: g.trailingAnchor, constant: -24),
            field.topAnchor.constraint(equalTo: sub.bottomAnchor, constant: 28),
            field.heightAnchor.constraint(equalToConstant: 48),

            button.leadingAnchor.constraint(equalTo: field.leadingAnchor),
            button.trailingAnchor.constraint(equalTo: field.trailingAnchor),
            button.topAnchor.constraint(equalTo: field.bottomAnchor, constant: 12),
            button.heightAnchor.constraint(equalToConstant: 48),

            hint.leadingAnchor.constraint(equalTo: field.leadingAnchor),
            hint.trailingAnchor.constraint(equalTo: field.trailingAnchor),
            hint.topAnchor.constraint(equalTo: button.bottomAnchor, constant: 18)
        ])
    }

    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        if (Store.base ?? "").isEmpty { field.becomeFirstResponder() }
    }

    func textFieldShouldReturn(_ textField: UITextField) -> Bool {
        connect()
        return true
    }

    @objc private func connect() {
        guard let url = Store.normalize(field.text ?? "") else {
            let a = UIAlertController(title: "地址不对", message: "像 http://192.168.1.20:3081 这样填一个完整地址。", preferredStyle: .alert)
            a.addAction(UIAlertAction(title: "好", style: .default, handler: nil))
            present(a, animated: true, completion: nil)
            return
        }
        field.resignFirstResponder()
        Store.base = url.absoluteString
        guard let window = view.window else { return }
        let vc = WebViewController(base: url)
        UIView.transition(with: window, duration: 0.25, options: .transitionCrossDissolve, animations: {
            window.rootViewController = vc
        }, completion: nil)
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
        view.backgroundColor = UIColor(red: 0.082, green: 0.082, blue: 0.090, alpha: 1)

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
        sheet.addAction(UIAlertAction(title: "重新设置地址", style: .destructive, handler: { _ in
            Store.base = nil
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
        w.backgroundColor = UIColor(red: 0.082, green: 0.082, blue: 0.090, alpha: 1)

        if let raw = Store.base, !raw.isEmpty, let url = URL(string: raw) {
            w.rootViewController = WebViewController(base: url)
        } else {
            w.rootViewController = SetupViewController()
        }
        window = w
        w.makeKeyAndVisible()
        return true
    }
}

UIApplicationMain(CommandLine.argc, CommandLine.unsafeArgv, nil, NSStringFromClass(AppDelegate.self))
