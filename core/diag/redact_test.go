package diag

import (
	"strings"
	"testing"
)

func TestRedactSynctoolURIAndFragmentSecrets(t *testing.T) {
	cases := []struct {
		name  string
		in    string
		leaks []string
		wants []string
	}{
		{
			name:  "synctool_and_gssh_sync_uris",
			in:    "pair=synctool://pair?v=1&r=ABCD1234#k=SuperSecretKey99 legacy=gssh-sync://relay.example.com?token=LegacyTok88 end",
			leaks: []string{"SuperSecretKey99", "ABCD1234", "LegacyTok88"},
			wants: []string{"synctool://[REDACTED]", "gssh-sync://[REDACTED]"},
		},
		{
			name:  "url_fragment_and_query_secrets",
			in:    "https://relay.example.com/v1/offer#k=FragKey111&s=FragSalt222&secret=FragSec333&key=FragK444&token=FragTok555",
			leaks: []string{"FragKey111", "FragSalt222", "FragSec333", "FragK444", "FragTok555"},
			wants: []string{"#k=[REDACTED]", "&s=[REDACTED]", "&secret=[REDACTED]", "&key=[REDACTED]", "&token=[REDACTED]"},
		},
		{
			name:  "case_insensitive_fragment_keys",
			in:    "https://host.local/cb#K=UpperK999&TOKEN=UpperTok888&S=UpperSalt777",
			leaks: []string{"UpperK999", "UpperTok888", "UpperSalt777"},
			wants: []string{"#K=[REDACTED]", "&TOKEN=[REDACTED]", "&S=[REDACTED]"},
		},
		{
			name:  "app_proxy_password_json_and_kv",
			in:    `{"appProxyHost":"127.0.0.1","appProxyPassword":"MyProxySecret99","proxyPassword":"SrvProxySecret88"} appProxyPassword=PlainProxySecret77`,
			leaks: []string{"MyProxySecret99", "SrvProxySecret88", "PlainProxySecret77"},
			wants: []string{`"appProxyPassword":"[REDACTED]`, `"proxyPassword":"[REDACTED]`, `appProxyPassword=[REDACTED]`},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := Redact(tc.in)
			for _, leak := range tc.leaks {
				if strings.Contains(out, leak) {
					t.Fatalf("Redact leaked %q in %q", leak, out)
				}
			}
			for _, want := range tc.wants {
				if !strings.Contains(out, want) {
					t.Fatalf("expected %q in redacted output %q", want, out)
				}
			}
		})
	}
}
