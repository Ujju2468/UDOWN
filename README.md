# UDown | Windows 11 x64 • 1.0 alpha 1

## First launch
1. Extract the whole ZIP. Verify the digest from PowerShell with Get-FileHash .\UDown.exe. Compare with SHA256.txt. This is an unsigned development executable. Do not bypass antivirus or Windows security warnings.
2. Open UDown.exe as your regular Windows account. Leave its console open. If the browser does not open, paste the printed 127.0.0.1 address into your browser. Close the console to stop the service.
3. Security → Check readiness. The local-only policy requires Defender active, real-time protection enabled, definitions no older than 48 hours, MAPSReporting 0 and SubmitSamplesConsent 2. Standard Windows configurations can fail this test. Do not weaken your security settings. A failed check means transfers remain disabled. The app never changes those settings.
4. Security → Refresh rules. This explicitly contacts raw.githubusercontent.com to retrieve HaGeZi TIF Medium wildcard rules. Lists older than eight hours are rejected. Refresh manually when needed. No third-party URL checks.
5. Home → paste a public HTTPS address for a file you have permission to save → Check link → Save. Start with a small direct JPG or PNG you control. Direct inspection requests the first 512 bytes and page discovery reads up to about 2 MiB. Files are staged under %LOCALAPPDATA%\UDown, scanned and checked before release. Look in %USERPROFILE%\Downloads\UDown, then use History → Reveal.
6. Stop if a check fails. Test with harmless data only. Never use real malware to check this build.

## What to expect
- Direct file types include JPEG, PNG, GIF, WebP, MP4, WebM, MOV, MP3, WAV, Ogg, M4A and FLAC when signatures and MIME agree. Some variants will be rejected. Static page links are candidates until verified. Source height labels are unverified. No arbitrary conversion, quality generation or streaming manifests.
- No dedicated YouTube, Shorts, Instagram, Facebook, X, Reddit, Google Images, Pinterest, Spotify or Amazon extractors yet. A page may expose only thumbnails. Never assume they represent the video. PDF release and other documents remain blocked pending active-content checks. Unsupported formats, login-only sources and DRM playback cannot be saved.
- Settings → Smart folders sorts by detected type. A single worker uses a 64 KiB buffer, approximate rate limiting after each chunk, a free-space floor and maximum file size. Zero rate means unlimited. New limits apply at the next start. Local fixed NTFS profile required. Unknown lengths are blocked.
- Pause and crash recovery restart from byte zero with fresh checks. Nonprivate jobs younger than 48 hours return on launch. Startup removes leftover parts. Cancellation during scanning may take time. A crash at the exact release boundary can leave a saved file without history. Check the folder before restarting. No automatic overwrites.
- History records six fields per success, purged after 90 days on next startup. The user field is the USERNAME environment value. Analytics counts categories and formats for rolling 1, 7 and 30 day windows. No separate event log. Private mode excludes new jobs from durable history and recovery, including analytics. It does not hide downloaded files, browser or OS traces. Phone inbox is separate.
- Encrypted profile uses Windows DPAPI for app state and feed cache. Temporary media and final files are ordinary bytes. Pending phone requests and nonprivate jobs contain links. No telemetry. Destination sites, DNS and feed hosting still see network traffic. Windows and browser services have independent policies. The app cannot prove system-wide privacy.

## Security limits
This is a development build. Use a test profile and known benign files only. Failures are deliberately blocking. Rules are authenticated by HTTPS, with format, count, timestamp and in-process rollback checks. Independent publisher signatures and durable rollback protection are outstanding. Domain matching cannot catch every malicious URL. Type checks are signatures, not complete format validation. Scanner integration and inherited profile permissions require Windows verification. The app does not sandbox every parser or defend against a compromised local account. No blanket guarantee of safety.

## Development
Go 1.24.4 or newer. Use a supported, patched toolchain. The executable embeds index.html. No Python, Node or Rust runtime needed. Linux build is a UI harness with security/storage operations disabled. From this directory on Windows run:

    go mod verify
    go test ./...
    go vet ./...
    go build -trimpath -o UDown.exe .

The Git snapshot is included as UDown.bundle. Use git clone UDown.bundle UDown-src for the source history. No GitHub remote was created. Keep profiles, downloads, certificates and signing material out of Git.
