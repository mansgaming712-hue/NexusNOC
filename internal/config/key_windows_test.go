package config

import (
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func checkKeyAccess(t *testing.T, path string) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	control, _, err := sd.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		t.Fatal("key inherits directory permissions", err)
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil || acl.AceCount == 0 {
		t.Fatal("key has no restrictive ACL", err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	var service, system bool
	for i := uint16(0); i < acl.AceCount; i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, uint32(i), &ace); err != nil {
			t.Fatal(err)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		account := sid.Equals(user.User.Sid)
		localSystem := sid.IsWellKnown(windows.WinLocalSystemSid)
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || (!account && !localSystem) {
			t.Fatal("unexpected principal or ACE on generated key")
		}
		service = service || account
		system = system || localSystem
	}
	if !service || !system {
		t.Fatal("missing service or system access")
	}
}
