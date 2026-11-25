package monitor

import (
	"fmt"
	"os"
	"os/user"
	"strings"
	"syscall"

	"github.com/linuxdlp/agent/internal/localnotify"
	"github.com/linuxdlp/agent/pkg/apitypes"
	"github.com/rs/zerolog/log"
)

// localNotify ajan ↔ kullanıcı-oturumu daemon IPC sunucusu (Listen: StartLocalIPC).
var localNotify = localnotify.NewServer(localnotify.SocketPath)

// StartLocalIPC IPC soketini açar. Pano işleyicisi (varsa) önceden kayıtlı
// olmalı ki daemon'lara pano okuması istendiği bildirilsin.
func StartLocalIPC() error { return localNotify.Listen() }

// eventUID olayın ait olduğu kullanıcının uid'ini bulur: önce details["uid"],
// sonra details["user"] (kullanıcı adı), en son hedef dosyanın sahibi.
// Bilinmiyorsa (sistem olayı) false: bildirim HİÇ KİMSEYE gönderilmez —
// yanlış kullanıcıya göstermek (sızıntı) göstermemekten kötüdür; olay yine
// de raporlanır ve journald'e yazılır.
func eventUID(details map[string]string) (uint32, bool) {
	if uid, ok := localnotify.UIDFromString(details["uid"]); ok {
		return uid, true
	}
	if name := details["user"]; name != "" {
		if u, err := user.Lookup(name); err == nil {
			return localnotify.UIDFromString(u.Uid)
		}
	}
	if p := details["path"]; p != "" {
		if fi, err := os.Lstat(p); err == nil {
			if st, ok := fi.Sys().(*syscall.Stat_t); ok {
				return st.Uid, true
			}
		}
	}
	return 0, false
}

func enrichPolicyDetails(details map[string]string, rule *apitypes.PolicyRule, action apitypes.Action) {
	if rule == nil {
		return
	}
	if rule.ID != "" {
		details["rule_id"] = rule.ID
	}
	if action != "" {
		details["action_taken"] = string(action)
	}
	if rule.Category != "" {
		details["rule_category"] = rule.Category
	}
	if len(rule.Tags) > 0 {
		details["rule_tags"] = strings.Join(rule.Tags, ",")
	}
	if rule.Description != "" {
		details["rule_description"] = rule.Description
	}
}

func notifyIfNeeded(action apitypes.Action, rule *apitypes.PolicyRule, details map[string]string) {
	if rule == nil {
		return
	}

	// Her tetiklenen kuralı root'un journald'de okuyabileceği şekilde, hangi
	// kuralın hangi hedefte hangi eylemi tetiklediğini açıkça logla.
	logPolicyHit(action, rule, details)

	// Masaüstü pop-up'ı yalnızca kullanıcıyı bilgilendiren eylemlerde göster.
	if action != apitypes.ActionNotify && action != apitypes.ActionBlock {
		return
	}

	uid, ok := eventUID(details)
	if !ok {
		log.Debug().Str("rule_id", rule.ID).Msg("bildirim atlandı: olayın kullanıcısı bilinmiyor")
		return
	}
	localNotify.Notify(uid, notifyTitle(action), notifyBody(action, rule, details))
}

// notifyTitle masaüstü bildiriminin resmi başlığını üretir.
func notifyTitle(action apitypes.Action) string {
	if action == apitypes.ActionBlock {
		return "LinuxDLP — Erişim Engellendi"
	}
	return "LinuxDLP — Güvenlik Uyarısı"
}

// notifyBody kullanıcıya NEYE takıldığını, NEREDE olduğunu ve HANGİ işlemin
// uygulandığını resmi bir dille bildirir. Örn:
//
//	Yasaklı içerik tespit edildi: T.C. Kimlik Numarası
//	Dosya: /home/kullanici/Masaüstü/dlptest.docx
//	Uygulanan işlem: İşlem kayıt altına alındı ve yöneticiye bildirildi.
func notifyBody(action apitypes.Action, rule *apitypes.PolicyRule, details map[string]string) string {
	var b strings.Builder
	b.WriteString(violationSubject(rule, details))
	if loc := locationPhrase(details); loc != "" {
		b.WriteString("\n")
		b.WriteString(loc)
	}
	b.WriteString("\nUygulanan işlem: ")
	b.WriteString(actionOfficial(action, details))
	return b.String()
}

// violationSubject tetiklenen ihlalin konusunu seçer: önce tespit edilen hassas
// veri türleri (varsa), yoksa kural açıklaması/kategorisi.
func violationSubject(rule *apitypes.PolicyRule, details map[string]string) string {
	if hum := humanMatchTypes(details["match_types"]); hum != "" {
		return "Yasaklı içerik tespit edildi: " + hum
	}
	if rule.Description != "" {
		return rule.Description
	}
	if rule.Category != "" {
		return "Politika ihlali: " + rule.Category
	}
	return "Veri güvenliği politikası ihlali tespit edildi"
}

// locationPhrase ihlalin nerede gerçekleştiğini etiketli biçimde döndürür.
func locationPhrase(details map[string]string) string {
	switch {
	case details["path"] != "":
		return "Dosya: " + details["path"]
	case details["source"] == "clipboard":
		return "Kaynak: Pano içeriği (kopyala/yapıştır)"
	case details["app"] != "":
		return "Uygulama: " + details["app"]
	case details["remote_addr"] != "":
		return "Hedef adres: " + details["remote_addr"]
	case details["device"] != "":
		return "Aygıt: " + details["device"]
	case details["source"] != "":
		return "Kaynak: " + details["source"]
	}
	return ""
}

// actionOfficial uygulanan eylemin kullanıcıya gösterilecek resmi karşılığı.
// block yalnızca dosya kanalında (yazıldıktan sonra karantina) uygulanır; diğer
// kanallarda engelleme yoktur (docs/KANAL-DAVRANIS-MATRISI.md), metin bunu abartmaz.
func actionOfficial(action apitypes.Action, details map[string]string) string {
	switch action {
	case apitypes.ActionBlock:
		if details["path"] != "" && details["source"] != "clipboard" {
			return "Dosya karantinaya alındı ve yöneticiye bildirildi."
		}
		return "Bu işlem politika gereği yasaktır; kayıt altına alındı ve yöneticiye bildirildi."
	case apitypes.ActionNotify:
		return "İşlem kayıt altına alındı ve yöneticiye bildirildi."
	case apitypes.ActionAlert:
		return "Güvenlik alarmı oluşturuldu."
	default:
		return "Kayıt altına alındı."
	}
}

// matchTypeNamesTR hassas veri türü tanımlayıcılarının resmi Türkçe karşılıkları
// (bkz. sensitive.go patterns). Bilinmeyen tür olduğu gibi gösterilir.
var matchTypeNamesTR = map[string]string{
	"tckn":                 "T.C. Kimlik Numarası",
	"vkn":                  "Vergi Kimlik Numarası",
	"credit_card":          "Kredi Kartı Numarası",
	"iban_tr":              "IBAN",
	"iban":                 "IBAN",
	"email":                "E-posta Adresi",
	"passport_tr":          "Pasaport Numarası",
	"ipv4_private":         "Özel Ağ IP Adresi",
	"document_fingerprint": "Korunan Doküman",
}

// humanMatchTypes "tckn,iban_tr" gibi virgüllü listeyi "T.C. Kimlik Numarası,
// IBAN" biçimine çevirir (tekrarsız).
func humanMatchTypes(csv string) string {
	if csv == "" {
		return ""
	}
	seen := map[string]bool{}
	var names []string
	for _, t := range strings.Split(csv, ",") {
		t = strings.TrimSpace(t)
		if t == "" {
			continue
		}
		name, ok := matchTypeNamesTR[t]
		if !ok {
			name = t
		}
		if seen[name] {
			continue
		}
		seen[name] = true
		names = append(names, name)
	}
	return strings.Join(names, ", ")
}

// actionVerb eylemin Türkçe insan-okunur karşılığını döndürür.
func actionVerb(action apitypes.Action) string {
	switch action {
	case apitypes.ActionBlock:
		return "BLOKLANDI ve karantinaya alındı"
	case apitypes.ActionAlert:
		return "ALARM üretildi"
	case apitypes.ActionNotify:
		return "kullanıcı uyarıldı"
	case apitypes.ActionJustify:
		return "gerekçe istendi"
	case apitypes.ActionLog:
		return "loglandı"
	default:
		return "kaydedildi"
	}
}

// ruleLabel kuralın insan tarafından okunabilir adını seçer.
func ruleLabel(rule *apitypes.PolicyRule) string {
	if rule.Description != "" {
		return rule.Description
	}
	if rule.Category != "" {
		return rule.Category + " kuralı"
	}
	return "Kural " + rule.ID
}

// hitTarget olayın hedefini (dosya yolu, adres, uygulama vb.) details'tan seçer.
func hitTarget(details map[string]string) string {
	for _, k := range []string{"path", "source", "remote_addr", "app", "device", "cmdline"} {
		if v := details[k]; v != "" {
			return v
		}
	}
	return "(bilinmeyen hedef)"
}

// logPolicyHit hangi kuralın hangi hedefte hangi eylemi tetiklediğini
// journald'ye yazar. Örn: "TCKN transferi kuralı nedeniyle
// /home/x/rapor.xlsx BLOKLANDI ve karantinaya alındı".
func logPolicyHit(action apitypes.Action, rule *apitypes.PolicyRule, details map[string]string) {
	target := hitTarget(details)
	msg := fmt.Sprintf("%s nedeniyle %s %s", ruleLabel(rule), target, actionVerb(action))

	evt := log.Info()
	if action == apitypes.ActionBlock || action == apitypes.ActionAlert {
		evt = log.Warn()
	}
	evt = evt.
		Str("rule_id", rule.ID).
		Str("action", string(action)).
		Str("target", target)
	if rule.Category != "" {
		evt = evt.Str("category", rule.Category)
	}
	if mt := details["match_types"]; mt != "" {
		evt = evt.Str("match_types", mt)
	}
	evt.Msg(msg)
}
