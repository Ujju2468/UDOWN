# Test record

Passed in the Linux build workspace
- Windows amd64 cross-compilation and Windows-targeted go vet
- Go tests for URL and IP filtering, byte signatures, disk reserve and bandwidth math, session rejection, feed format, expiry by missing date and subdomain matching
- Chromium UI harness with all seven pages and loopback URL refusal
- Parsed a real HaGeZi wildcard feed fixture using a substituted fresh date for parser compatibility only. Production requires the original date.

Still required on Windows 11 and phones
- Launch, DPAPI persistence, Defender policy checks, threat and scanner failure paths, NTFS origin marker and same-volume release
- Authorized end-to-end downloads with redirects, slow transfers and interruptions. Confirm file hash independently and check that blocked saves leave no final file.
- Set maximum size below a known file size and reserve above available disk space. Expect refusal. Confirm private jobs never return. Confirm nonprivate jobs require restart after process termination.
- Verify phone trust, offline retry, replay behavior, Wi-Fi isolation and rejection. Check data flows with a network monitor before sensitive use.
- Validate performance on 8 GB hardware. No memory or speed claims yet.
