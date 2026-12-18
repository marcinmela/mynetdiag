diagnostics-tab = Diagnostyka
diagnostics-description = Kreator krok po kroku, odcinki ścieżki z poziomami dowodu, test przepływów i główne ustalenie.

## Szybki skan (S11)

diagnostics-scan-title = Szybki skan
diagnostics-scan-help = Trwa 1–3 minuty. Sprawdza ten komputer, router, dostawcę internetu i DNS, a potem wyjaśnia, co znalazł.
diagnostics-scan-start = Uruchom szybki skan
diagnostics-scan-start-full = Uruchom pełną diagnostykę
diagnostics-scan-full-help = Pełna diagnostyka sprawdza też DNS: protokoły (TCP, DNS przez TLS, HTTPS i QUIC), pamięć podręczną, spóźnione odpowiedzi, przechwytywanie, podmienione błędy, DNSSEC i duże odpowiedzi. Sprawdza też sieć: router (UPnP, NAT-PMP, PCP), MTU ścieżki, IPv6, HTTPS, QUIC, porty wychodzące i strony logowania, korzystając z example.com, Cloudflare (1.1.1.1), Google (8.8.8.8) i sprawdzania łączności Google. Około minuty dłużej.
diagnostics-scan-stop = Zatrzymaj
diagnostics-scan-finished-saved = Skan się zakończył, a jego wyniki są zapisane.
diagnostics-scan-finished-not-saved = Skan się zakończył, ale nie udało się zapisać jego wyników.

diagnostics-runs-title = Zapisane skany
diagnostics-runs-empty = Nie ma jeszcze żadnych skanów.
diagnostics-runs-started = Początek
diagnostics-runs-duration = Czas trwania
diagnostics-runs-outcome = Wynik
diagnostics-runs-show = Pokaż
# $started – data i godzina skanu
diagnostics-runs-show-label = Pokaż skan z { $started }
diagnostics-runs-main-finding = Główne ustalenie

# $seconds – pełne sekundy
diagnostics-duration-seconds = { $seconds } s
# $minutes, $seconds – pełne minuty i pozostałe sekundy
diagnostics-duration-minutes = { $minutes } min { $seconds } s

diagnostics-outcome-running = W toku
diagnostics-outcome-completed = Zakończony
diagnostics-outcome-time-limit = Przerwany po limicie czasu
diagnostics-outcome-invalidated = Sieć się zmieniła
diagnostics-outcome-no-fingerprint = Nie odczytano stanu sieci
diagnostics-outcome-cancelled = Zatrzymany
diagnostics-outcome-interrupted = Przerwany

## Pokazany skan (S13, makieta 02)

diagnostics-empty = Nie ma jeszcze skanu do pokazania. Uruchom szybki skan albo obejrzyj demo, żeby zobaczyć, jak wyglądają wyniki.
diagnostics-run-missing = Ten skan nie jest już zapisany.
# $id – numer skanu (jako tekst)
diagnostics-chip-run = Skan nr { $id }
diagnostics-chip-demo = Demo
diagnostics-demo-show = Pokaż demo
diagnostics-demo-close = Zamknij demo
diagnostics-demo-title = Demo: przykładowe dane
diagnostics-demo-body = To wyniki sesji, od której zaczął się Lagtrail, ze zmyślonymi adresami. Nie są pomiarami Twojej sieci i nic z nich nie jest zapisywane.

diagnostics-link-cable = kabel
diagnostics-link-wifi = Wi-Fi
diagnostics-link-cellular = sieć komórkowa
diagnostics-link-tunnel = tunel
diagnostics-link-other = łącze

## Kreator

diagnostics-wizard-title = Kreator
diagnostics-step-quick-scan = Szybki skan
diagnostics-step-path-segments = Odcinki ścieżki
diagnostics-step-flow-test = Test przepływów
diagnostics-step-loss-direction = Kierunek strat
diagnostics-step-experiments = Eksperymenty
diagnostics-step-isp-report = Raport dla dostawcy
diagnostics-state-done = Zrobione
diagnostics-state-partial = Zrobione częściowo
diagnostics-state-skipped = Pominięte
diagnostics-state-failed = Nie do użycia
diagnostics-state-not-needed = Niepotrzebne
diagnostics-state-current = Następny krok
diagnostics-state-pending = Jeszcze nie
# $duration – np. „2 min 14 s”
diagnostics-scan-time = Czas skanu: { $duration }
# $count – liczba sond wysłanych przez skan
diagnostics-probes-sent = Wysłane sondy: { $count }
# $state – jeden z trzech tekstów poniżej
diagnostics-fingerprint = Odcisk sieci: { $state }
diagnostics-fingerprint-match = bez zmian
diagnostics-fingerprint-changed = zmienił się w trakcie skanu
diagnostics-fingerprint-not-checked = nie sprawdzony na końcu
diagnostics-repeat-scan = Powtórz skan
diagnostics-export-evidence = Eksportuj dowody (.zip)

## Odcinki ścieżki

diagnostics-segments-title = Odcinki ścieżki
diagnostics-segments-level = poziom dowodu
diagnostics-segment-computer = Ten komputer
diagnostics-segment-local-link = Wi-Fi lub kabel
diagnostics-segment-router-lan = Router (sieć lokalna)
diagnostics-segment-router-wan-nat = Router (strona internetu, NAT)
diagnostics-segment-isp = Dostawca internetu
diagnostics-segment-internet = Internet za dostawcą
diagnostics-segment-services = Usługi (DNS)
# $finding – tytuł ustalenia, które obwinia odcinek
diagnostics-segment-suspect = { $finding }
# $finding – tytuł ustalenia, które oczyszcza odcinek
diagnostics-segment-cleared = Nie jest przyczyną ({ $finding })
diagnostics-segment-not-implicated = Nic tu nie wskazuje
# $title – tytuł ostrzeżenia
diagnostics-warning-title = Ostrzeżenie o pomiarze: { $title }
diagnostics-open-local-network-settings = Otwórz ustawienia sieci lokalnej

## Test przepływów

diagnostics-flow-title = Test przepływów
diagnostics-flow-none = Ten skan nie ma testu przepływów.
diagnostics-flow-group = Protokół
# $targets – adresy; $protocol – np. „UDP/53 (DNS)”; $flows, $repetitions – liczby
diagnostics-flow-subtitle = { $targets } · { $protocol } · przepływy × próby: { $flows } × { $repetitions }
# $port – port (jako tekst)
diagnostics-protocol-dns = UDP/{ $port } (DNS)
diagnostics-protocol-udp = UDP/{ $port }
diagnostics-protocol-tcp = TCP/{ $port }
diagnostics-protocol-icmp = ICMP (ping)
# $protocol – jak wyżej
diagnostics-flow-heatmap = Przepływy { $protocol }, jeden wiersz na przepływ
# $port – port źródłowy (jako tekst); $target – adres
diagnostics-flow-row-target = { $port } → { $target }
# $flow – nazwa przepływu; $answered, $attempts – liczby
diagnostics-flow-row = Przepływ { $flow }: odpowiedzi { $answered } z { $attempts }
diagnostics-attempt-answered = odpowiedź
diagnostics-attempt-late = spóźniona odpowiedź
diagnostics-attempt-lost = utracona
diagnostics-attempt-rejected = odrzucona
diagnostics-attempt-not-measured = nie zmierzono
diagnostics-flow-verdict-no-loss = Bez strat
diagnostics-flow-verdict-random-loss = Losowe straty
diagnostics-flow-verdict-flow-dependent = Zależne od przepływu
diagnostics-flow-verdict-all-flows-dead = Żaden przepływ nie odpowiada
diagnostics-flow-verdict-inconclusive = Za mało przepływów do oceny
# $dead, $flows, $consistent – liczby przepływów
diagnostics-flow-dead = Martwe przepływy: { $dead }/{ $flows } · spójne: { $consistent }/{ $flows }
# $p – wartość p, sformatowana
diagnostics-flow-p-value = Szansa na taki wynik przy losowych stratach: p = { $p }
# $dead, $flows – przepływy wszystkich protokołów; $groups – protokoły ze stratami zależnymi od przepływu, z $total
diagnostics-flow-overall = Wszystkie protokoły: martwe przepływy { $dead }/{ $flows }, zależność od przepływu w { $groups } z { $total }
diagnostics-flow-cancelled = Test przepływów zatrzymano wcześniej; to próby, które zdążył wykonać.

## Ustalenia

diagnostics-main-title = Główne ustalenie
diagnostics-main-none = Ten skan nie dał żadnego ustalenia do pokazania. Zobacz ostrzeżenia o pomiarze powyżej.
# $segments – lista odcinków ścieżki
diagnostics-main-suspects = Gdzie może leżeć: { $segments }
# $segments – lista odcinków ścieżki
diagnostics-main-cleared = To nie przyczyna, tylko objaw: { $segments }
diagnostics-why = Dlaczego tak sądzimy?
diagnostics-next-title = Proponowane kolejne kroki
diagnostics-next-order = najpierw najwięcej informacji najmniejszym wysiłkiem
diagnostics-next-experiment = Eksperyment: aplikacja poprowadzi Cię przez niego i porówna wyniki.
diagnostics-next-start = Zacznij
diagnostics-other-problems = Inne problemy
diagnostics-notes-title = Zauważone też (nie są usterkami)

## Testy DNS (pełna diagnostyka, S21)

diagnostics-dns-title = Testy DNS
diagnostics-dns-server = Serwer DNS
diagnostics-dns-role-system = tego komputera
diagnostics-dns-role-public = publiczny
diagnostics-dns-role-router = routera
diagnostics-dns-udp = UDP
diagnostics-dns-tcp = TCP
diagnostics-dns-dot = DoT
diagnostics-dns-doh = DoH
diagnostics-dns-doq = DoQ
diagnostics-dns-not-tested = –
diagnostics-dns-works = działa
# $ms – mediana czasu do odpowiedzi w milisekundach
diagnostics-dns-works-ms = { $ms } ms
diagnostics-dns-fails = brak odpowiedzi
# $answered, $attempts – liczby
diagnostics-dns-mixed = { $answered } z { $attempts }
# $cached, $uncached – milisekundy
diagnostics-dns-cache = Nazwy w pamięci podręcznej: { $cached } ms; nowe nazwy: { $uncached } ms
# $late, $sent – liczby
diagnostics-dns-late = Odpowiedzi po limicie czasu: { $late } z { $sent }
diagnostics-dns-identity-same = Zapytania zwykłe i szyfrowane trafiły do tego samego serwera
diagnostics-dns-identity-different = Na zwykłe zapytania odpowiedział inny serwer
diagnostics-dns-identity-plain-failed = Odpowiedź przyszła tylko na zapytania szyfrowane
diagnostics-dns-nxdomain-kept = Nieistniejące nazwy: odpowiedź poprawna
# $rewritten, $queries – liczby
diagnostics-dns-nxdomain-rewritten = Nieistniejące nazwy z podanym adresem: { $rewritten } z { $queries }
diagnostics-dns-dnssec-validating = Sprawdza podpisy DNSSEC
diagnostics-dns-dnssec-not-validating = Nie sprawdza podpisów DNSSEC
diagnostics-dns-large-ok = Duże odpowiedzi docierają
diagnostics-dns-large-udp-lost = Duże odpowiedzi giną przez UDP
diagnostics-dns-large-tcp-broken = Skróconych odpowiedzi nie da się pobrać przez TCP

## Testy sieci (pełna diagnostyka, S21 część 2)

diagnostics-net-title = Testy sieci
diagnostics-net-test = Test
diagnostics-net-result = Wynik
diagnostics-net-not-tested = –
diagnostics-net-works = działa
diagnostics-net-failed = nie udało się
diagnostics-net-no-answer = brak odpowiedzi
# $ms – milisekundy
diagnostics-net-ms = { $ms } ms
diagnostics-net-router = Router (UPnP, NAT-PMP, PCP)
diagnostics-net-router-silent = Nie odpowiedział ani na UPnP, ani na NAT-PMP, ani na PCP
diagnostics-net-router-unnamed = Nie podał modelu
# $protocols – protokoły, na które router odpowiedział, np. „UPnP, NAT-PMP”
diagnostics-net-router-protocols = Odpowiedział: { $protocols }
diagnostics-net-wan-public = Strona internetowa: adres publiczny
diagnostics-net-wan-shared = Strona internetowa: adres współdzielony (NAT operatora)
diagnostics-net-wan-private = Strona internetowa: adres prywatny (przed nim jest drugi router)
# $hours – pełne godziny
diagnostics-net-uptime-hours = Czas pracy: { $hours } h
# $days, $hours – pełne dni i pozostałe godziny
diagnostics-net-uptime-days = Czas pracy: { $days } d { $hours } h
diagnostics-net-captive = Strona logowania (captive portal)
diagnostics-net-captive-open = brak
diagnostics-net-captive-portal = odpowiedziała strona logowania
diagnostics-net-https = HTTPS
diagnostics-net-https-certificate = certyfikat nie został przyjęty
diagnostics-net-large = Duże pobieranie (MTU ścieżki)
diagnostics-net-large-ok = dotarło w całości
diagnostics-net-large-stalled = utknęło
diagnostics-net-ipv6 = IPv4 i IPv6
diagnostics-net-ipv6-no-route = Brak trasy IPv6: nie testowano
# $family – IPv4 lub IPv6; $answered, $sent – połączenia
diagnostics-net-ipv6-family = { $family }: połączono { $answered } z { $sent }
# $family – IPv4 lub IPv6; $answered, $sent – połączenia; $ms – mediana czasu w milisekundach
diagnostics-net-ipv6-family-ms = { $family }: połączono { $answered } z { $sent }, { $ms } ms
diagnostics-net-quic = QUIC (HTTP/3)
diagnostics-net-port = Port wychodzący
diagnostics-net-port-open = otwarty
diagnostics-net-port-closed = odrzucony (sieć go przepuściła)
