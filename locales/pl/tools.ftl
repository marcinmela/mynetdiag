tools-tab = Narzędzia
tools-description = Narzędzia ręczne: ping, traceroute, zapytanie DNS, port TCP, czasy HTTP, test prędkości.

## Nazwy narzędzi

tools-ping = Ping
tools-trace = Traceroute / MTR
tools-dns = Zapytanie DNS
tools-tcp = Port TCP
tools-http = Czasy HTTP
tools-whoami = Kto mi odpowiada
tools-speed = Test prędkości

tools-ping-help = Wysyła zapytania ICMP echo i mierzy czas odpowiedzi, straty i jitter.
tools-trace-help = Pokazuje routery na drodze do hosta. Jedna runda to traceroute; więcej rund daje statystyki MTR dla każdego przeskoku. Router, który nie odpowiada, nie musi gubić pakietów.
tools-dns-help = Zadaje jednemu serwerowi DNS jedno pytanie i pokazuje wszystkie rekordy odpowiedzi.
tools-tcp-help = Otwiera połączenie TCP z portem: otwarty (odpowiada), zamknięty (odmawia) lub filtrowany (brak odpowiedzi).
tools-http-help = Pobiera jeden adres URL i dzieli czas na DNS, połączenie, TLS, oczekiwanie na pierwszy bajt i pobieranie. Przekierowania nie są wykonywane.
tools-whoami-help = Pokazuje adres publiczny widziany z internetu i sieć (AS), do której należy. Pyta przez DNS resolver Cloudflare i Team Cymru.

## Pola formularza

tools-field-target = Host lub adres
tools-field-target-placeholder = example.com
tools-field-count = Liczba
tools-field-interval = Odstęp (ms)
tools-field-timeout = Limit czasu (ms)
tools-field-payload = Dane (bajty)
tools-field-protocol = Protokół
tools-field-tls-name = Nazwa TLS
tools-field-tls-name-help = Nazwa, którą musi mieć certyfikat serwera. Puste: nazwa lub adres serwera.
tools-field-doh-path = Ścieżka
tools-field-port = Port
tools-field-max-hops = Maks. przeskoków
tools-field-mode = Tryb
tools-mode-traceroute = Traceroute
tools-mode-mtr = MTR
tools-field-rounds = Rundy
tools-field-server = Serwer DNS
tools-field-server-placeholder = Adres, opcjonalnie z :portem
tools-server-system = Systemowy: { $address }
tools-field-name = Nazwa
tools-field-name-placeholder = example.com albo adres dla PTR
tools-field-record-type = Typ rekordu
tools-field-url = URL
tools-field-url-placeholder = https://example.com/
tools-field-method = Metoda

tools-protocol-icmp = ICMP
tools-protocol-udp = UDP
tools-protocol-tcp = TCP
tools-protocol-dot = DNS przez TLS (DoT)
tools-protocol-doh = DNS przez HTTPS (DoH)
tools-protocol-doq = DNS przez QUIC (DoQ)

## Uruchamianie

tools-start = Start
tools-stop = Zatrzymaj
tools-copy = Kopiuj wyniki
tools-copied = Skopiowano
tools-monitor = Zamień w monitor
tools-monitor-saved = Zapisano jako monitor { $id }, wstrzymany. Można go włączyć, gdy będzie dostępna karta Monitory.
tools-monitor-failed = Nie udało się zapisać monitora.
tools-monitor-dns-server = Monitor DNS pyta adres na porcie swojego protokołu: podaj serwer jako adres bez portu.
tools-monitor-http-method = Monitory HTTP używają GET: zmień metodę na GET, aby zapisać to zapytanie jako monitor.
tools-monitor-trace-protocol = Monitory MTR używają ICMP: zmień protokół na ICMP, aby zapisać ten pomiar jako monitor.

tools-state-running = Trwa…
tools-state-completed = Zakończono
tools-state-stopped = Zatrzymano
tools-state-time-limit = Zatrzymano po upływie limitu czasu
tools-state-failed = Niepowodzenie
tools-time-limit = Zatrzyma się najpóźniej po { $seconds } s.

tools-failure-not-resolved = Nie udało się zamienić nazwy na adres.
tools-failure-ipv6 = To narzędzie nie mierzy jeszcze adresów IPv6 przez ICMP. Użyj adresu IPv4 albo innego protokołu.
tools-failure-interrupted = Pomiar został przerwany.

tools-error-invalid = Sprawdź pole „{ $field }”.
tools-error-busy = Działa zbyt wiele narzędzi. Zatrzymaj jedno i spróbuj ponownie.

## Statusy sondy

tools-status-ok = odpowiedź
tools-status-timeout = brak odpowiedzi
tools-status-late = spóźniona odpowiedź
tools-status-refused = połączenie odrzucone
tools-status-port-unreachable = port nieosiągalny
tools-status-host-unreachable = host nieosiągalny
tools-status-network-unreachable = sieć nieosiągalna
tools-status-prohibited = zablokowane przez router (administracyjnie)
tools-status-network-down = sieć nie działa
tools-status-malformed = błędna odpowiedź
tools-status-certificate = certyfikat nie został przyjęty
tools-status-tls = nieudane połączenie szyfrowane
# $code – kod statusu HTTP
tools-status-http = serwer odpowiedział HTTP { $code }
tools-status-error = błąd ({ $code })
tools-status-cancelled = zatrzymano
tools-status-unsupported = nieobsługiwane w tym systemie
tools-status-blocked = system nie pozwala

## Liczby

tools-ms = { NUMBER($value, maximumFractionDigits: 1) } ms
tools-percent = { NUMBER($value, style: "percent", maximumFractionDigits: 1) }
tools-none = —

## Ping i TCP

tools-summary-sent = Wysłane
tools-summary-answered = Z odpowiedzią
tools-summary-lost = Utracone
tools-summary-late = Spóźnione
tools-summary-errors = Błędy
tools-summary-not-measured = Niezmierzone
tools-summary-min = Min.
tools-summary-avg = Śr.
tools-summary-max = Maks.
tools-summary-stdev = Odch. std.
tools-summary-jitter = Jitter
tools-col-seq = #
tools-col-from = Od
tools-col-result = Wynik
tools-samples-recent = Ostatnie { $shown } z { $total }

tools-tcp-open = Otwarty: port przyjmuje połączenia.
tools-tcp-closed = Zamknięty: host odrzuca połączenia na tym porcie.
tools-tcp-filtered = Filtrowany: brak odpowiedzi, zapora może odrzucać połączenie.
tools-tcp-mixed = Wyniki mieszane: zobacz próby poniżej.

## Traceroute / MTR

tools-col-ttl = Przeskok
tools-col-router = Router
tools-col-missing = Bez odpowiedzi
tools-col-last = Ostatni
tools-col-verdict = Ocena
tools-trace-rounds = Runda { $rounds } z { $planned }
tools-trace-reached = Cel osiągnięty na przeskoku { $ttl }.
tools-trace-not-reached = Cel nie odpowiedział.
tools-trace-loss = Straty u celu: { NUMBER($loss, style: "percent", maximumFractionDigits: 1) }.
tools-trace-loss-from = Straty zaczynają się na przeskoku { $ttl } lub tuż przed nim.
tools-trace-silent = (brak odpowiedzi)
tools-verdict-responding = odpowiada
tools-verdict-silent = nie odpowiada (to nie strata)
tools-verdict-rate-limited = ogranicza odpowiedzi (to nie strata)
tools-verdict-lossy = straty od tego miejsca
tools-verdict-destination = cel
tools-verdict-inconclusive = niejasne
tools-verdict-beyond-reach = za ostatnią odpowiedzią

## DNS

tools-dns-rcode = Kod odpowiedzi
tools-dns-time = Czas
tools-dns-connect = Połączenie TCP
tools-dns-handshake = Uzgadnianie TLS/QUIC
tools-dns-tls = Szyfrowanie
tools-dns-flags = Flagi
tools-dns-size = Rozmiar
tools-bytes = { $bytes } B
tools-dns-answers = Odpowiedź
tools-dns-authority = Autorytatywne
tools-dns-additional = Dodatkowe
tools-dns-no-records = Brak rekordów.
tools-dns-truncated = Odpowiedź została obcięta: zapytaj ponownie przez TCP, aby zobaczyć całość.
tools-dns-flag-aa = autorytatywna
tools-dns-flag-tc = obcięta
tools-dns-flag-rd = rekursja żądana
tools-dns-flag-ra = rekursja dostępna
tools-dns-flag-ad = dane uwierzytelnione
tools-dns-flag-cd = sprawdzanie wyłączone
tools-col-name = Nazwa
tools-col-ttl-seconds = TTL
tools-col-type = Typ
tools-col-data = Dane

## HTTP

tools-http-phase-dns = DNS
tools-http-phase-connect = Połączenie TCP
tools-http-phase-tls = Uzgadnianie TLS
tools-http-phase-wait = Oczekiwanie na pierwszy bajt
tools-http-phase-body = Pobieranie
tools-http-total = Razem
tools-http-status = Status
tools-http-address = Adres
tools-http-tls = TLS
tools-http-server = Serwer
tools-http-location = Przekierowuje do
tools-http-content-type = Typ treści
tools-http-body = Treść
tools-http-body-truncated = { $bytes } B (odczyt przerwany na limicie)
tools-http-url-phase = sprawdzanie adresu URL
tools-http-request-phase = wysyłanie zapytania
tools-http-response-phase = odczyt odpowiedzi
tools-http-body-phase = odczyt treści
tools-http-failed = Niepowodzenie w fazie: { $phase }. Przyczyna: { $reason }.
tools-http-error-invalid-url = to nie jest adres http:// ani https://
tools-http-error-timeout = minął limit czasu
tools-http-error-cancelled = zatrzymano
tools-http-error-name = nie udało się zamienić nazwy na adres
tools-http-error-refused = połączenie odrzucone
tools-http-error-unreachable = host nieosiągalny
tools-http-error-reset = połączenie zamknięte przedwcześnie
tools-http-error-certificate = certyfikat nie został zaakceptowany
tools-http-error-tls = uzgadnianie TLS nie powiodło się
tools-http-error-protocol = odpowiedź nie jest poprawnym HTTP
tools-http-error-blocked = system nie pozwala
tools-http-error-other = nieoczekiwany błąd

## Kto mi odpowiada

tools-whoami-address = Adres publiczny
tools-whoami-asn = Sieć (AS)
tools-whoami-as-name = Operator
tools-whoami-prefix = Ogłaszany prefiks
tools-whoami-country = Kraj
tools-whoami-registry = Rejestr
tools-whoami-not-found = Nie znaleziono.
tools-whoami-failed = Zapytanie pozostało bez odpowiedzi.
tools-whoami-skipped = Nie sprawdzano.

## Test prędkości (S22)

tools-speed-help = Mierzy prędkość pobierania i wysyłania oraz to, o ile rośnie opóźnienie, gdy łącze jest zajęte (bufferbloat), z oceną od A do F. Inne monitory czekają, dopóki test trwa.
tools-speed-start = Uruchom test prędkości
tools-speed-server-mlab = Serwer: najbliższy serwer M-Lab
tools-speed-server-cloudflare = Serwer: Cloudflare (speed.cloudflare.com)
tools-speed-server-own-settings = Serwer: własny (Ustawienia)
# $host – nazwa lub adres serwera
tools-speed-server-own = Serwer: { $host }
# $perTest – MB na test; $used – MB zużyte dziś; $daily – MB na dzień
tools-speed-limits = Do { $perTest } MB na test · dziś zużyto { $used } z { $daily } MB
tools-speed-consent-title = Przed pierwszym testem prędkości
tools-speed-consent-mlab-what = Test korzysta z Measurement Lab (M-Lab), publicznej platformy badawczej. Twój komputer przez około 20 sekund pobiera i wysyła dane do najbliższego serwera M-Lab.
tools-speed-consent-mlab-published = M-Lab publikuje każdy test jako otwarte dane, razem z Twoim publicznym adresem IP, czasem i wynikiem. Opublikowane dane są przechowywane bezterminowo.
# $limit – MB na test
tools-speed-consent-mlab-data = Test zużywa do { $limit } MB danych; na szybkim łączu kończy się wcześniej, po osiągnięciu limitu.
tools-speed-consent-mlab-alternative = Jeśli nie chcesz, aby Twój adres był publikowany, wybierz w Ustawieniach Cloudflare albo własny serwer: wtedy nic nie jest publikowane.
tools-speed-consent-privacy = Polityka prywatności M-Lab
tools-speed-consent-aup = Zasady korzystania z M-Lab
tools-speed-consent-accept-mlab = Zgadzam się: testy na M-Lab
tools-speed-consent-cloudflare-what = Test przez około 20 sekund pobiera i wysyła dane do serwerów testu prędkości Cloudflare (speed.cloudflare.com).
tools-speed-consent-cloudflare-ip = Cloudflare widzi Twój publiczny adres IP, jak każda strona internetowa, zgodnie ze swoją polityką prywatności. Lagtrail nie wysyła Cloudflare wyników i nic nie jest publikowane.
tools-speed-consent-accept-cloudflare = Zgadzam się: testy na Cloudflare
tools-speed-consent-cloudflare-privacy = Polityka prywatności Cloudflare
tools-speed-consent-own-what = Test przez około 20 sekund pobiera i wysyła dane do serwera ustawionego w Ustawieniach. Nic nie jest publikowane.
# $limit – MB na test
tools-speed-consent-own-data = Test zużywa do { $limit } MB danych.
tools-speed-consent-accept = Zgadzam się: testy na moim serwerze
tools-speed-metered-title = Połączenie taryfowe
tools-speed-metered-body = To połączenie jest taryfowe (na przykład hotspot telefonu albo tryb niskiego zużycia danych). Test prędkości jest tu domyślnie wyłączony: może zużyć dużo danych.
tools-speed-metered-allow = Mimo to wykonaj ten jeden test
tools-speed-phase-locate = Szukam najbliższego serwera…
tools-speed-phase-idle = Mierzę opóźnienie na wolnym łączu…
tools-speed-phase-download = Pobieranie, z pomiarem opóźnienia pod obciążeniem…
tools-speed-phase-upload = Wysyłanie, z pomiarem opóźnienia pod obciążeniem…
tools-speed-download = Pobieranie
tools-speed-upload = Wysyłanie
tools-speed-idle = Opóźnienie (wolne łącze)
tools-speed-grade = Ocena bufferbloatu
# $grade – od A do F
tools-speed-grade-label = Ocena bufferbloatu { $grade }
# $value – milisekundy dodane pod obciążeniem
tools-speed-added = +{ $value } ms pod obciążeniem
tools-speed-latency = Opóźnienie pod obciążeniem
tools-speed-loaded-download = Podczas pobierania
tools-speed-loaded-upload = Podczas wysyłania
tools-speed-col-median = Mediana
tools-speed-col-p90 = 90. percentyl
tools-speed-col-added = Dodane
tools-speed-col-lost = Utracone
tools-speed-col-when = Kiedy
tools-speed-data = Zużyte dane
# $target – mierzony adres
tools-speed-probe-icmp = Opóźnienie: ping do { $target }
tools-speed-probe-tcp = Opóźnienie: połączenia TCP do { $target }
tools-speed-failed-locate = Nie znaleziono serwera M-Lab (może być zajęty). Spróbuj później albo użyj własnego serwera.
tools-speed-failed-transfer = Nie udało się przesłać żadnych danych do serwera ani z niego.
tools-speed-history = Ostatnie testy
tools-speed-by-monitor = monitor
# $value – megabity na sekundę
tools-speed-mbps = { NUMBER($value, maximumFractionDigits: 1) } Mbit/s
# $value – megabajty
tools-speed-mb = { NUMBER($value, maximumFractionDigits: 1) } MB
