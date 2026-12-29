package app

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/KevinGandalf/mpvpn-e2/internal/core/openvpn"
)

// File is a certificate or key that belongs to an OpenVPN profile.
type File struct {
	Name string `json:"name"`
	Data []byte `json:"data"`
}

var (
	authLine = regexp.MustCompile(`(?mi)^[ \t]*auth-user-pass\b[^\r\n]*`)
	authTag  = regexp.MustCompile(`(?mi)^[ \t]*<auth-user-pass>`)
)

// inGerman explains the errors users can do something about.
var inGerman = []struct{ part, text string }{
	{"compression is insecure", "Das Profil verlangt Komprimierung (comp-lzo). Sie ist unsicher und wird nicht unterstützt"},
	{"TAP (layer 2)", "TAP-Profile (dev tap) gehen nicht, nur dev tun"},
	{"static-key mode", "Profile nur mit statischem Schlüssel (secret) gehen nicht"},
	{"PKCS#12", "PKCS12-Dateien (.p12) gehen nicht. Nimm die Dateien ca, cert und key einzeln"},
	{"protected with a passphrase", "Der private Schlüssel ist mit einem Kennwort geschützt. Entferne es vorher"},
	{"do not belong together", "Zertifikat und privater Schlüssel gehören nicht zusammen"},
	{"two files fit", "Mehrere Dateien passen auf denselben Zweck. Wähle nur die richtige aus"},
	{"neither a client certificate", "Dem Profil fehlen Zertifikat oder Benutzername"},
	{"is not supported (supported:", "Der Server nutzt eine Verschlüsselung, die MPVPN nicht kann"},
	{"no supported data cipher", "Der Server nutzt eine Verschlüsselung, die MPVPN nicht kann"},
}

func ovpnError(text string) string {
	if strings.Contains(text, openvpn.ErrAuthFailed.Error()) {
		return "Der Server hat die Anmeldung abgelehnt. Prüfe Benutzername, Passwort und Zertifikat"
	}
	for _, g := range inGerman {
		if strings.Contains(text, g.part) {
			return g.text
		}
	}
	return "OpenVPN: " + text
}

// completeOVPN puts files, user name and password into the profile and checks
// that nothing is missing.
func completeOVPN(profile string, files []File, user, pass string) (string, error) {
	var fs []openvpn.File
	for _, f := range files {
		fs = append(fs, openvpn.File{Name: f.Name, Data: f.Data})
	}
	conf, _, err := openvpn.WithFiles(profile, fs, false)
	if err != nil {
		return "", errors.New(ovpnError(err.Error()))
	}
	if conf, _, err = openvpn.CheckCerts(conf); err != nil {
		return "", errors.New(ovpnError(err.Error()))
	}
	var missing []string
	for _, m := range openvpn.MissingFiles(conf) {
		missing = append(missing, m.Label())
	}
	if len(missing) > 0 {
		return "", fmt.Errorf("Zu diesem Profil fehlen noch Dateien: %s. Wähle sie zusammen mit dem Profil aus", strings.Join(missing, ", "))
	}
	if authLine.MatchString(conf) && !authTag.MatchString(conf) {
		if user == "" || pass == "" {
			return "", errors.New("Dieses Profil braucht Benutzername und Passwort deines VPN-Anbieters")
		}
		if strings.ContainsAny(user+pass, "\r\n") {
			return "", errors.New("Benutzername und Passwort dürfen keinen Zeilenumbruch enthalten")
		}
		conf = authLine.ReplaceAllLiteralString(conf, "auth-user-pass") // drops a file name
		conf = strings.TrimRight(conf, "\r\n") + "\n<auth-user-pass>\n" + user + "\n" + pass + "\n</auth-user-pass>\n"
	}
	if _, err := openvpn.Parse(conf); err != nil {
		return "", errors.New(ovpnError(err.Error()))
	}
	return conf, nil
}
