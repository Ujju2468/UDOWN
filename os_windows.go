package main

import (
	"context"
	"errors"
	"fmt"
	"golang.org/x/sys/windows"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unsafe"
)

func crypt(b []byte, enc bool) ([]byte, error) {
	if len(b) == 0 {
		return nil, errUnsafe
	}
	in := windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
	var out windows.DataBlob
	var e error
	if enc {
		e = windows.CryptProtectData(&in, nil, nil, 0, nil, 1, &out)
	} else {
		e = windows.CryptUnprotectData(&in, nil, nil, 0, nil, 1, &out)
	}
	if e != nil {
		return nil, e
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return append([]byte{}, unsafe.Slice(out.Data, out.Size)...), nil
}
func free(p string) int64 {
	var n uint64
	w, _ := windows.UTF16PtrFromString(p)
	if windows.GetDiskFreeSpaceEx(w, &n, nil, nil) != nil {
		return 0
	}
	return int64(n)
}
func safeDir(p string) bool {
	if len(filepath.VolumeName(p)) != 2 {
		return false
	}
	root, _ := windows.UTF16PtrFromString(filepath.VolumeName(p) + "\\")
	var fs [32]uint16
	if windows.GetVolumeInformation(root, nil, 0, nil, nil, nil, &fs[0], 32) != nil || windows.UTF16ToString(fs[:]) != "NTFS" || windows.GetDriveType(root) != windows.DRIVE_FIXED {
		return false
	}
	for {
		w, e := windows.UTF16PtrFromString(p)
		if e != nil {
			return false
		}
		a, e := windows.GetFileAttributes(w)
		if e != nil || a&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return false
		}
		if filepath.Dir(p) == p {
			return true
		}
		p = filepath.Dir(p)
	}
}
func powershell(script, file string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe"), "-NoProfile", "-NonInteractive", "-Command", "$ErrorActionPreference='Stop';"+script+";Write-Output 'UDOWN_OK'")
	cmd.Env = append(os.Environ(), "UDOWN_FILE="+file)
	out, e := cmd.Output()
	if e != nil || strings.TrimSpace(string(out)) != "UDOWN_OK" {
		return errors.New("Verification failed. Check Defender health, local-only policy and scan status. File blocked.")
	}
	return nil
}

const health = `$s=Get-MpComputerStatus;$p=Get-MpPreference;if($null -eq $p.MAPSReporting -or $null -eq $p.SubmitSamplesConsent -or !$s.AntivirusEnabled -or !$s.RealTimeProtectionEnabled -or !$s.AntivirusSignatureLastUpdated -or ((Get-Date)-$s.AntivirusSignatureLastUpdated).TotalHours -gt 48 -or [int]$p.MAPSReporting -ne 0 -or [int]$p.SubmitSamplesConsent -ne 2){throw 'Policy'};`

func scan(p string) error {
	return powershell(health+`$f=$env:UDOWN_FILE;$exe=Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe';$result=& $exe -Scan -ScanType 3 -File $f -DisableRemediation;if($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $f)){throw 'Blocked'};if(Get-MpThreatDetection | Where-Object {($_.Resources -join ' ').Contains($f)}){throw 'Threat'}`, p)
}
func reveal(p string) {
	exec.Command(filepath.Join(os.Getenv("SystemRoot"), "explorer.exe"), "/select,", p).Start()
}
func open(u string) {
	fmt.Println("Open", u)
	exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", u).Start()
}
func lock() {
	_, e := windows.CreateMutex(nil, true, windows.StringToUTF16Ptr("Local\\UDownDesk11"))
	if e != nil {
		panic("Already open")
	}
}
