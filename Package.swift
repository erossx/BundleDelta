// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "BundleDelta",
    platforms: [.macOS(.v13)],
    products: [.executable(name: "bundledelta", targets: ["BundleDelta"])],
    targets: [.executableTarget(name: "BundleDelta")]
)
