#[cfg(target_os = "windows")]
const MANIFEST: &str = r#"
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="1.0.0.0" processorArchitecture="*" name="XWall" type="win32"/>
  <description>XWall firewall and resource monitor</description>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="requireAdministrator" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <!-- Windows 10 / 11 -->
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
      <!-- Windows 8.1 -->
      <supportedOS Id="{1f676c76-80e1-4239-95bb-83d0f6d0da78}"/>
    </application>
  </compatibility>
  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>
    </dependentAssembly>
  </dependency>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2, PerMonitor</dpiAwareness>
    </windowsSettings>
  </application>
</assembly>
"#;

fn main() {
    #[cfg(target_os = "windows")]
    let attrs = {
        // Firewall apps must run elevated or WFP denies every call.
        tauri_build::Attributes::new()
            .windows_attributes(tauri_build::WindowsAttributes::new().app_manifest(MANIFEST))
    };
    #[cfg(not(target_os = "windows"))]
    let attrs = tauri_build::Attributes::new();
    // `try_build` panics inside tauri-winres when the RC compiler is
    // missing (e.g. `cargo check` cross-compiling to msvc on Linux
    // without llvm-rc). Resource embedding only matters for the final
    // Windows artifact, which CI builds natively with a full MSVC
    // toolchain, so skip it when no RC tool is available.
    match tauri_build::try_build(attrs) {
        Ok(()) => {}
        Err(e) => {
            let msg = e.to_string();
            if msg.contains("llvm-rc") || msg.contains("rc.exe") || msg.contains("NotAttempted") {
                println!("cargo:warning=skipping Windows resource embedding (no RC tool on this host): {msg}");
                return;
            }
            panic!("failed to run tauri-build: {e}");
        }
    }
}
