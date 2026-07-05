package netutil

import (
	"time"

	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"
)

// WatchNetworkChanges, ağ arayüzü ve IP adresi değişikliklerini netlink
// üzerinden dinler ve değişiklik olduğunda onChange'i (debounce ile) çağırır.
// Amaç: sunucuya sürekli bağlantı denemek yerine yalnızca ağ durumu değiştiğinde
// (kablo takıldı, Wi-Fi değişti, VPN açıldı, IP yenilendi) yeniden denemek.
//
// Dönen stop fonksiyonu dinleyiciyi kapatır. Netlink soketi açılamazsa hata
// döner; çağıran tarafın bunu ölümcül saymaması beklenir (özellik opsiyoneldir).
func WatchNetworkChanges(onChange func()) (stop func(), err error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}

	sa := &unix.SockaddrNetlink{
		Family: unix.AF_NETLINK,
		Groups: unix.RTMGRP_LINK | unix.RTMGRP_IPV4_IFADDR | unix.RTMGRP_IPV6_IFADDR | unix.RTMGRP_IPV4_ROUTE,
	}
	if err := unix.Bind(fd, sa); err != nil {
		unix.Close(fd)
		return nil, err
	}

	done := make(chan struct{})
	go func() {
		buf := make([]byte, 8192)
		// Debounce: kısa sürede gelen olay kümesini tek bir onChange'e indir.
		const debounce = 3 * time.Second
		var lastFire time.Time
		for {
			n, _, rerr := unix.Recvfrom(fd, buf, 0)
			select {
			case <-done:
				return
			default:
			}
			if rerr != nil {
				if rerr == unix.EINTR {
					continue
				}
				return
			}
			if n <= 0 {
				continue
			}
			if time.Since(lastFire) < debounce {
				continue
			}
			lastFire = time.Now()
			log.Debug().Msg("ağ durumu değişti, sunucuya yeniden bağlanma tetikleniyor")
			onChange()
		}
	}()

	return func() {
		close(done)
		unix.Close(fd)
	}, nil
}
