# Wersja wiersza poleceń (lagtrail-cli).

cli-usage =
    Użycie: lagtrail <polecenie> [opcje]

    Polecenia:
      local    Pokaż połączenie lokalne: interfejsy, trasy, DNS, proxy, VPN, liczniki i uprawnienia.
      scan     Uruchom szybki skan (najwyżej 3 minuty): odcisk sieci, opóźnienia i straty, test przepływów, traceroute i MTR.

    Opcje polecenia „local”:
      --json           Wypisz JSON zamiast tekstu.
      --watch          Działaj dalej i zgłaszaj zmiany sieci na bieżąco. Ctrl+C kończy.
      --no-lan-check   Pomiń sprawdzanie uprawnienia „Sieć lokalna” w macOS, które wysyła kilka pakietów w sieci lokalnej.

    Opcje polecenia „scan”:
      --json           Wypisz JSON zamiast tekstu.
      --no-lan-check   Pomiń sprawdzanie uprawnienia „Sieć lokalna” w macOS.
      --no-public-lookup   Nie pytaj Cloudflare i Team Cymru o adres publiczny i jego operatora sieci.
      --full           Uruchom pełną diagnostykę: szybki skan, a potem testy DNS (protokoły, w tym DNS przez TLS, HTTPS i QUIC, pamięć podręczna, spóźnione odpowiedzi, przechwytywanie, podmienione błędy, DNSSEC, duże odpowiedzi) i testy sieci (router, MTU ścieżki, IPv6, HTTPS, QUIC, porty wychodzące, strony logowania), około minuty dłużej.

    Skan pyta Cloudflare (1.1.1.1) o adres publiczny, a Team Cymru (przez DNS) o jego operatora sieci, chyba że podano --no-public-lookup.
    Z --full testy DNS pytają też serwery DNS systemu, 1.1.1.1 i 8.8.8.8 przez TLS i HTTPS o example.com, losowe nazwy w .invalid i .com, klucze strefy głównej i dnssec-failed.org (domenę testową z uszkodzonym podpisem), a 1.1.1.1 o whoami.cloudflare, chyba że podano --no-public-lookup.
    Z --full testy sieci pytają też router (NAT-PMP, PCP i UPnP, którego wyszukiwanie trafia też na grupę multicast sieci lokalnej; używana jest tylko odpowiedź routera) o model, adres internetowy i czas pracy oraz wysyłają zapytania do jego serwera DNS; pobierają https://example.com/, https://one.one.one.one/ i https://dns.google/; pobierają http://connectivitycheck.gstatic.com/generate_204 (sprawdzanie łączności Google), by zauważyć stronę logowania; otwierają QUIC do 1.1.1.1 i 8.8.8.8 na porcie UDP 443; łączą się z 1.1.1.1 na portach TCP 80, 443 i 853 oraz z 8.8.8.8 na 443 i 853; a przy trasie IPv6 łączą się z 1.1.1.1 i 2606:4700:4700::1111 na porcie 443.
    Jeśli sieć zmieni się w trakcie skanu, wyniki są odrzucane (kod wyjścia 3).
    Kod wyjścia: 0 gotowe, 1 przekroczony limit czasu, 3 zmiana sieci, 4 nie udało się odczytać sieci, 130 przerwano.
cli-error-unknown-command = Nieznane polecenie: { $command }
cli-error-unknown-option = Nieznana opcja: { $option }

## Rodzaje interfejsów

cli-kind-ethernet = Ethernet
cli-kind-wifi = Wi-Fi
cli-kind-cellular = komórkowy
cli-kind-tunnel = VPN lub tunel
cli-kind-ppp = PPP
cli-kind-bridge = mostek
cli-kind-loopback = pętla zwrotna
cli-kind-peer-to-peer = Wi-Fi bezpośrednie
cli-kind-other = inny
# Interfejs z rodzajem, np. „en0 (Wi-Fi)”.
cli-interface = { $name } ({ $kind })

## Stany uprawnień

cli-permission-granted = dozwolone
cli-permission-denied = zablokowane
cli-permission-not-determined = jeszcze nie zapytano
cli-permission-restricted = zablokowane przez zasady
cli-permission-service-disabled = usługi lokalizacji są wyłączone
cli-permission-not-required = niepotrzebne w tym systemie
cli-permission-unknown = nie udało się ustalić
cli-permission-not-checked = nie sprawdzono

## „lagtrail local”

cli-local-title = { -app-name }: połączenie lokalne
cli-local-unsupported = jeszcze niedostępne w tym systemie
cli-local-failed = nie udało się odczytać ({ $error })
cli-local-none = brak
cli-local-default-route = Trasa domyślna: { $interface }, brama { $gateway }
cli-local-default-route-no-gateway = Trasa domyślna: { $interface }, bez bramy
cli-local-no-default-route = Brak trasy domyślnej: komputer nie jest połączony z siecią.
cli-local-other-route = Połączony także: { $interface }, brama { $gateway }
cli-local-interfaces = Interfejsy:
cli-local-interface-connected = { $interface }: połączony
cli-local-interface-no-link = { $interface }: brak łącza
# Szybkość łącza w megabitach na sekundę.
cli-local-link-speed = { $speed } Mb/s
cli-local-duplex-full = pełny dupleks
cli-local-duplex-half = półdupleks
cli-local-dns = DNS:
cli-local-dns-default = wszystkie nazwy: { $servers }
cli-local-dns-domain = nazwy w { $domain }: { $servers }
cli-local-dns-search = domeny wyszukiwania: { $domains }
cli-local-proxy = Proxy:
cli-local-proxy-server = proxy { $protocol }: { $server }
cli-local-proxy-pac = plik automatycznej konfiguracji: { $url }
cli-local-proxy-wpad = automatyczne wykrywanie proxy jest włączone
cli-local-vpn = VPN:
cli-local-vpn-full = { $interface }: { $addresses }, przenosi cały ruch
cli-local-vpn-split = { $interface }: { $addresses }, przenosi tylko część ruchu
cli-local-vpn-service = skonfigurowany VPN „{ $name }”: { $status }
cli-local-routes = Tablica tras: { $count ->
    [one] jedna trasa
    [few] { $count } trasy
   *[many] { $count } tras
} (--json je pokazuje).
cli-local-counters = Liczniki interfejsów:
cli-local-counters-full = { $interface }: pakiety odebrane { $rx_packets } (błędy { $rx_errors }, odrzucone { $rx_drops }), pakiety wysłane { $tx_packets } (błędy { $tx_errors }, odrzucone { $tx_drops }), kolizje { $collisions }
cli-local-counters-bytes = { $interface }: bajty odebrane { $rx_bytes }, bajty wysłane { $tx_bytes }
cli-local-stack = UDP i TCP od uruchomienia systemu:
cli-local-stack-udp = UDP: datagramy na port bez gniazda (często spóźnione odpowiedzi) { $no_socket }, odrzucone z powodu pełnego bufora odbioru { $full }
cli-local-stack-tcp = TCP: segmenty danych wysłane { $sent }, wysłane ponownie { $retransmitted }, przekroczenia czasu retransmisji { $timeouts }
cli-local-stack-tcp-hidden = TCP: macOS pokazuje te liczniki tylko administratorom.
cli-local-permissions = Uprawnienia:
cli-local-permission-location = Lokalizacja (nazwa sieci Wi-Fi): { $state }
cli-local-permission-local-network = Sieć lokalna: { $state }
cli-local-permission-icmp = Ping bez uprawnień administratora: { $state }
cli-local-permission-cli = W macOS narzędzie wiersza poleceń dostaje te uprawnienia od aplikacji, w której działa, np. od terminala, a nie od { -app-name }.

## „lagtrail local --watch”

cli-watch-started = Obserwuję zmiany sieci ({ $source }). Naciśnij Ctrl+C, aby zakończyć.
cli-watch-source-route-socket = powiadomienia systemu
cli-watch-source-polling = sprawdzanie co 2 sekundy
cli-event-primary-changed = Połączenie przeszło z { $from } na { $to }.
cli-event-primary-gained = Połączono przez { $to }.
cli-event-primary-lost = Rozłączono: brak trasy domyślnej.
cli-event-gateway = Zmieniła się brama.
cli-event-interface-up = { $interface }: połączono.
cli-event-interface-down = { $interface }: rozłączono.
cli-event-addresses = { $interface }: zmieniły się adresy.
cli-event-dns = Zmieniły się serwery DNS.
cli-event-local-network = Uprawnienie „Sieć lokalna”: { $state }

## „lagtrail scan”

cli-scan-title = { -app-name }: szybki skan
cli-scan-progress-fingerprint = Odczytuję odcisk sieci…
cli-scan-progress-stage = Mierzę, część { $index } z { $count } (najwyżej { $seconds } s)…
cli-scan-progress-final = Sprawdzam, czy sieć się nie zmieniła…
cli-scan-watch-unavailable = W trakcie tego skanu nie da się śledzić zmian sieci ({ $error }). Sieć zostanie porównana dopiero na końcu.
cli-scan-error-runtime = Nie udało się uruchomić skanu ({ $error }).
cli-scan-no-fingerprint = Nie udało się odczytać sieci, więc nic nie zmierzono.

## Odcisk sieci

cli-scan-network = Sieć:
cli-scan-connection = Połączenie: { $interface }
cli-scan-offline = Połączenie: brak (nie ma trasy domyślnej)
cli-scan-gateway = Brama: { $gateway }
cli-scan-gateway-mac = Brama: { $gateway }, adres MAC { $mac }
cli-scan-no-gateway = Brama: brak
cli-scan-dhcp-server = Serwer DHCP: { $server }
cli-scan-dhcp-none = Serwer DHCP: brak (adres nie pochodzi z DHCP)
cli-scan-dhcp-unknown = Serwer DHCP: jeszcze niedostępny w tym systemie
cli-scan-dns-servers = Serwery DNS: { $servers }
cli-scan-dns-none = Serwery DNS: brak
cli-scan-vpn-off = VPN: wyłączony
cli-scan-vpn-split = VPN: włączony, przenosi tylko część ruchu
cli-scan-vpn-full = VPN: włączony, przenosi cały ruch
cli-scan-proxy-on = Proxy: skonfigurowane
cli-scan-proxy-off = Proxy: brak
cli-scan-local-network = Uprawnienie „Sieć lokalna”: { $state }
cli-scan-public-address = Adres publiczny: { $address }
cli-scan-public-unknown = Adres publiczny: nieznany ({ $reason })
cli-scan-as = Operator sieci: AS{ $asn } { $name } (prefiks { $prefix }, kraj { $country })
cli-scan-as-unnamed = Operator sieci: AS{ $asn } (prefiks { $prefix }, kraj { $country })
cli-scan-as-unknown = Operator sieci: nieznany ({ $reason })
cli-scan-lookup-not-found = usługa nie dała użytecznej odpowiedzi
cli-scan-lookup-skipped = nie sprawdzano
cli-scan-lookup-disabled = wyłączone opcją --no-public-lookup
cli-scan-first-hop = Pierwszy publiczny węzeł: { $address }
cli-scan-first-hop-none = Pierwszy publiczny węzeł: nie znaleziono

## Sondy i cele

cli-scan-probe-icmp = ping
cli-scan-probe-tcp = połączenie TCP z portem { $port }
cli-scan-probe-dns = zapytanie DNS
cli-scan-probe-udp = UDP na port { $port }
cli-scan-target-gateway = brama { $address }
cli-scan-target-dns = serwer DNS { $address }
cli-scan-target-gateway-none = brama
cli-scan-target-dns-none = systemowe serwery DNS

## Stany sond

cli-status-ok = odpowiedź
cli-status-timeout = brak odpowiedzi
cli-status-cancelled = anulowano
cli-status-unsupported = nieobsługiwane w tym systemie ({ $feature })
cli-feature-icmp-v6-echo = ping przez IPv6
cli-feature-icmp-echo = ping
cli-feature-icmp-ttl = ping z limitem przeskoków
cli-feature-dns-message = pełne wiadomości DNS
cli-status-blocked-icmp-socket = zablokowane: ten użytkownik nie może wysyłać pingów (ping_group_range w Linuksie)
cli-status-blocked-os = zablokowane przez system (błąd { $code })
cli-error-connection-refused = połączenie odrzucone
cli-error-port-unreachable = port nieosiągalny
cli-error-host-unreachable = host nieosiągalny
cli-error-network-unreachable = sieć nieosiągalna
cli-error-admin-prohibited = zablokowane przez router lub zaporę
cli-error-unreachable = nieosiągalne (kod ICMP { $code })
cli-error-time-exceeded = po drodze przekroczono limit przeskoków
cli-error-addr-in-use = port źródłowy jest już zajęty
cli-error-addr-not-available = adres źródłowy jest niedostępny
cli-error-network-down = sieć nie działa
cli-error-malformed-reply = uszkodzona odpowiedź
cli-error-certificate = certyfikat nie został przyjęty
cli-error-tls = nieudane uzgodnienie TLS lub QUIC
cli-error-http-status = status HTTP { $code }
cli-error-invalid-spec = nieprawidłowe ustawienia sondy
cli-error-os = błąd systemu { $code }

## Kroki

cli-scan-step-time-limit = zatrzymano po upływie limitu czasu
cli-scan-step-cancelled = zatrzymano razem ze skanem
cli-scan-step-skipped = pominięto: { $reason }
cli-scan-step-failed = nie udało się uruchomić: { $reason }
cli-scan-fail-no-ports = brak wolnych portów źródłowych
cli-scan-fail-invalid = ustawienia zostały odrzucone
cli-scan-skip-no-gateway = nie ma bramy
cli-scan-skip-local-network = macOS nie pozwala tej aplikacji łączyć się z siecią lokalną
cli-scan-skip-no-dns = nie ma serwera DNS, którego można zapytać
cli-scan-skip-no-dead-flows = nie ma martwych przepływów
cli-scan-skip-not-reached = skan zatrzymał się przed tym krokiem

## Opóźnienia i straty

cli-scan-latency = Opóźnienia i straty:
cli-scan-series-label = { $target }, { $probe }
cli-scan-series-counts = odpowiedzi: { $answered } z { $sent }
cli-scan-series-rtt = czas odpowiedzi { $min } / { $avg } / { $max } ms (min. / śr. / maks.), zmienność { $jitter } ms
cli-scan-series-late =
    { $count ->
        [one] jedna odpowiedź przyszła za późno
        [few] { $count } odpowiedzi przyszły za późno
       *[many] { $count } odpowiedzi przyszło za późno
    }
cli-scan-series-status = { $count } × { $status }

## Test przepływów

cli-flow-title = Test przepływów ({ $flows } portów źródłowych × { $attempts } prób na protokół):
cli-flow-group = { $probe } do { $targets }: { $verdict }
cli-flow-counts = z { $flows } przepływów: żywe { $alive }, martwe { $dead }, mieszane { $mixed }; odpowiedzi na { $answered } z { $attempts } prób
cli-flow-p-value = prawdopodobieństwo przy losowych stratach { $p }
cli-flow-not-run = nie uruchomiono
cli-flow-no-loss = bez strat
cli-flow-random-loss = losowe straty
cli-flow-flow-dependent = straty zależą od przepływu
cli-flow-all-flows-dead = żaden przepływ nie dostaje odpowiedzi (cel nie odpowiada na ten protokół)
cli-flow-inconclusive = za mało pomiarów

## Ścieżki

cli-path-title = Ścieżki:
cli-path-traceroute = Traceroute do { $target }, { $probe }
cli-path-mtr =
    MTR do { $target }, { $probe }, { $rounds ->
        [one] jedna runda
        [few] { $rounds } rundy
       *[many] { $rounds } rund
    }
cli-path-reached =
    { $hops ->
        [one] cel osiągnięty po jednym przeskoku
       *[other] cel osiągnięty po { $hops } przeskokach
    }
cli-path-not-reached = cel nieosiągnięty
cli-path-destination-loss = straty u celu { $percent } %
cli-path-loss-from = straty zaczynają się od węzła { $hop }
cli-path-stopped = zatrzymano: { $status }
cli-path-hop-rtt = { $avg } ms
cli-path-hop-routers =
    { $count ->
        [few] , odpowiadają { $count } routery
       *[many] , odpowiada { $count } routerów
    }
cli-path-multipath = { $target }: na węzłach { $hops } odpowiada kilka routerów (równoważenie obciążenia)
cli-hop-responding = odpowiada
cli-hop-silent = milczy (nieznane, to nie strata)
cli-hop-rate-limited = ogranicza odpowiedzi (to nie strata)
cli-hop-lossy = od tego miejsca straty trwają
cli-hop-destination = cel
cli-hop-inconclusive = ostatnia odpowiedź, niejasne
cli-hop-beyond-reach = za ostatnią odpowiedzią

## Martwe przepływy

cli-dead-title = Martwe przepływy:
cli-dead-path = Ścieżka martwego przepływu ({ $probe }): { $result }
cli-dead-path-not-run = Ścieżka martwego przepływu: { $reason }
cli-dead-path-reaches-destination = tym razem dociera do celu
cli-dead-path-stops-after = nie dociera dalej niż do węzła { $hop }, przez który działający przepływ przechodzi
cli-dead-path-reaches-last-hop = dociera do ostatniego węzła przed celem
cli-dead-path-unclear = ścieżka nie pokazuje, gdzie się kończy
cli-direction = Kierunek strat: { $direction } (licznik interfejsu: { $counters })
cli-direction-not-run = Kierunek strat: { $reason }
cli-direction-on-this-computer = odpowiedzi docierają i giną na tym komputerze
cli-direction-replies-lost = odpowiedzi giną w drodze powrotnej
cli-direction-path-ends-after = pakiety nie docierają dalej niż do węzła { $hop }
cli-direction-before-this-computer = giną przed tym komputerem, w nieznanym miejscu
cli-direction-undetermined = nie ustalono
cli-rx-replies-reach = odpowiedzi docierają do interfejsu sieciowego
cli-rx-no-replies = żadne odpowiedzi nie docierają do interfejsu sieciowego
cli-rx-inconclusive = brak werdyktu: { $reason }
cli-rx-counter-unavailable = nie da się odczytać licznika
cli-rx-no-flows = brak przepływów do porównania
cli-rx-cancelled = przerwano wcześniej
cli-rx-good-flows-silent = działające przepływy nie dostały odpowiedzi
cli-rx-counter-misses-replies = licznik nie widzi odpowiedzi
cli-rx-too-noisy = za dużo innego ruchu
cli-rx-dead-flows-answer = martwe przepływy tym razem odpowiedziały
cli-rx-partial = dociera tylko część odpowiedzi

## Koniec skanu

cli-scan-invalidated = Skan zatrzymano, bo zmieniła się sieć. { $reason } Wyniki zostały odrzucone, bo mogłyby mieszać dwie sieci. Uruchom skan ponownie.
cli-scan-fingerprint-changed = Na końcu skanu różnią się od początku: { $fields }.
cli-scan-field-interface = połączenie
cli-scan-field-gateway = brama
cli-scan-field-gateway-mac = adres MAC bramy
cli-scan-field-dhcp-server = serwer DHCP
cli-scan-field-vpn = VPN
cli-scan-field-wifi-network = sieć Wi-Fi
cli-scan-finished = Skan zakończony po { $seconds } s.
cli-scan-time-limit = Skan osiągnął limit czasu po { $seconds } s; powyższe wyniki są niepełne.
cli-scan-cancelled = Skan przerwano po { $seconds } s; powyższe wyniki są niepełne.
cli-scan-watchdog =
    { $count ->
        [one] Jedna sonda przekroczyła swój limit czasu i została zatrzymana.
        [few] { $count } sondy przekroczyły swoje limity czasu i zostały zatrzymane.
       *[many] { $count } sond przekroczyło swoje limity czasu i zostało zatrzymanych.
    }
cli-diag-title = Diagnoza
cli-diag-none = Z tych pomiarów nie da się nic wywnioskować.
# $title – wniosek, $level – jak jest pewny
cli-diag-finding = { $title } ({ $level })
cli-diag-suspects = Gdzie: { $segments }
cli-diag-cleared = To nie jest przyczyna: { $segments }
cli-diag-why = Skąd to wiemy?
cli-diag-next = Co dalej:
