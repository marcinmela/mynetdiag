monitors-tab = Monitory
monitors-description = Monitory ciągłe z ich stanem, wykresy wybranego monitora oraz jego ustawienia i alerty.

## Nagłówek

monitors-range = Zakres czasu
monitors-range-1h = Ostatnia 1 h
monitors-range-6h = Ostatnie 6 h
monitors-range-24h = Ostatnie 24 h
monitors-range-7d = Ostatnie 7 dni
monitors-pause = Wstrzymaj wszystkie
monitors-resume = Wznów
monitors-paused = Pomiary są wstrzymane: { $reason }.
monitors-synthetic = Ta baza zawiera wygenerowany tydzień przykładowych danych (tylko adresy dokumentacyjne). Nic nie jest mierzone.

## Lista

monitors-list-title = Monitory
monitors-list-empty = Nie ma jeszcze monitorów. Dodaj monitor albo zacznij od szablonu.
monitors-add = Dodaj monitor
monitors-add-empty = Pusty monitor…
monitors-add-template = Z szablonu
monitors-column-name = Nazwa
monitors-column-type = Typ
monitors-column-every = Co
monitors-column-state = Stan
monitors-column-last-hour = Ost. 1 h
monitors-sparkline = Ostatnia godzina: { $name }
monitors-state-ok = OK
monitors-state-warn = Uwaga
monitors-state-down = Awaria
monitors-state-off = Wył.
monitors-state-waiting = Czeka
monitors-state-alert = Alert
monitors-every-seconds = { $n } s
monitors-every-minutes = { $n } min
monitors-every-hours = { $n } h
monitors-budget = Łączny budżet sond: { $used } pakietów/s (limit { $limit }/s)
monitors-database = Baza: { $size } · surowe próbki 14 dni · agregaty 1-minutowe 180 dni
monitors-size-kb = { $n } kB
monitors-size-mb = { $n } MB
monitors-size-gb = { $n } GB

## Nazwy automatyczne i typy

monitors-name-gateway = Brama
monitors-name-dns = DNS { $server }
monitors-name-dns-gateway = DNS routera
monitors-name-dns-system = DNS (systemowy)
# $name – nazwa monitora DNS; $protocol – np. „DOT”
monitors-name-dns-protocol = { $name } ({ $protocol })
monitors-name-public-ip = Adres publiczny
monitors-name-wifi = Sygnał Wi-Fi
monitors-name-speed = Test prędkości
monitors-name-bufferbloat = Opóźnienie pod obciążeniem
monitors-kind-icmp = ICMP
monitors-kind-tcp = TCP
monitors-kind-dns = DNS
monitors-kind-http = HTTP
monitors-kind-https = HTTPS
monitors-kind-mtr = MTR
monitors-kind-flow-test = Przepływy
monitors-kind-public-ip = Publiczny IP
monitors-kind-ntp = NTP
monitors-kind-wifi = Wi-Fi
monitors-kind-speed = Prędkość
monitors-kind-bufferbloat = Bufferbloat
monitors-type-icmp = Ping (ICMP)
monitors-type-tcp = Połączenie TCP
monitors-type-dns = Zapytanie DNS
monitors-type-http = Żądanie HTTP(S)
monitors-type-mtr = MTR (ścieżka)
monitors-type-flow-test = Test przepływów
monitors-type-public-ip = Adres publiczny i AS
monitors-type-ntp = Zegar (NTP)
monitors-type-wifi = Sygnał Wi-Fi
monitors-type-speed = Test prędkości
monitors-type-bufferbloat = Bufferbloat (opóźnienie pod obciążeniem)

## Wykresy

monitors-chart-select = Wybierz monitor, aby zobaczyć jego wykresy.
monitors-chart-icmp = Czas odpowiedzi (p10–p90)
monitors-chart-tcp = Czas połączenia TCP (p10–p90)
monitors-chart-dns = Czas odpowiedzi DNS (p10–p90)
monitors-chart-http = Całkowity czas HTTP (p10–p90)
monitors-chart-mtr = Czas do celu, MTR (p10–p90)
monitors-chart-ntp = Czas odpowiedzi NTP (p10–p90)
monitors-chart-wifi = Sygnał Wi-Fi, RSSI (p10–p90)
monitors-chart-load = Opóźnienie dodane pod obciążeniem
monitors-chart-runs = Przebiegi
monitors-chart-no-value = Ten typ monitora nie zapisuje czasu; wykres poniżej pokazuje jego nieudane przebiegi.
monitors-chart-failures-title = Przekroczenia czasu i błędy (% { $per })
monitors-per-minute = na minutę
monitors-per-5-minutes = na 5 minut
monitors-per-hour = na godzinę
monitors-chart-ms = ms
monitors-chart-dbm = dBm
monitors-chart-percent = %
monitors-chart-max = Maksimum
monitors-chart-stalled = Spóźniony takt (nie jest dowodem)
monitors-chart-gaps = Brak pomiaru
monitors-chart-lost = przekroczenia czasu
monitors-chart-errors = błędy
monitors-chart-zoomed = Powiększono · pokaż całość
monitors-resolution-raw = Każda próbka
monitors-resolution-1m = Przedziały 1-minutowe
monitors-resolution-5m = Przedziały 5-minutowe
monitors-resolution-1h = Przedziały 1-godzinne
monitors-resolution-hint = Długie zakresy pokazują 10.–90. percentyl każdego przedziału i medianę; powiększ, aby zobaczyć drobniejsze przedziały.
monitors-gap-sleep = Komputer był uśpiony
monitors-gap-network-change = Zmieniła się sieć
monitors-gap-metered = Połączenie taryfowe
monitors-gap-offline = Brak połączenia
monitors-gap-paused = Wstrzymane przez Ciebie
monitors-gap-not-running = Lagtrail nie działał
monitors-gap-load = Trwał test prędkości

## Edytor

monitors-editor-title = Ustawienia monitora: { $name }
monitors-editor-new = Nowy monitor
monitors-field-type = Typ
monitors-field-name = Nazwa
monitors-field-name-automatic = Automatyczna
monitors-field-enabled = Wł.
monitors-field-start-now = Zacznij mierzyć
monitors-field-target = Cel
monitors-field-target-hint = Nazwa hosta, adres albo „gateway” dla routera bieżącej sieci.
monitors-field-port = Port
monitors-field-count = Zapytań na cykl
monitors-field-timeout = Limit czasu
monitors-field-default = Domyślny
monitors-field-dns-server = Serwer DNS
monitors-field-dns-server-hint = „system” dla resolwerów systemu, „gateway” dla routera albo adres.
monitors-field-dns-name = Nazwa do sprawdzenia
monitors-field-record-type = Typ rekordu
monitors-field-random-subdomain = Losowa subdomena
monitors-field-random-subdomain-hint = Za każdym razem pyta o nową nazwę, więc żadna pamięć podręczna nie odpowie.
monitors-field-dns-protocol = Protokół
monitors-dns-protocol-udp = UDP
monitors-dns-protocol-tcp = TCP
monitors-dns-protocol-dot = DNS przez TLS (DoT)
monitors-dns-protocol-doh = DNS przez HTTPS (DoH)
monitors-dns-protocol-doq = DNS przez QUIC (DoQ)
monitors-field-tls-name = Nazwa TLS
monitors-field-tls-name-hint = Nazwa, którą musi mieć certyfikat serwera. Puste: adres serwera.
monitors-field-doh-path = Ścieżka DoH
monitors-field-url = URL
monitors-field-expect-status = Oczekiwany status
monitors-field-expect-status-any = Dowolny 2xx lub 3xx
monitors-field-max-hops = Maksymalnie przeskoków
monitors-field-flows = Przepływy
monitors-field-repetitions = Powtórzenia
monitors-field-flow-port = Port TCP
monitors-field-flow-port-icmp = ICMP echo
monitors-field-ntp-server = Serwer NTP
monitors-field-public-ip-hint = Sprawdza adres publiczny i jego sieć (AS) co interwał i po każdej zmianie sieci.
monitors-field-wifi-hint = Odczytuje z systemu sygnał, szum, prędkość nadawania, kanał i punkt dostępowy Wi-Fi. Niczego nie wysyła. Karta Wi-Fi pokazuje jego historię, roaming i rozłączenia.
monitors-field-load-hint = Uruchamia test prędkości na serwerze z Ustawień, z jego zgodą i limitami danych. Nigdy nie działa na połączeniu taryfowym, a inne monitory czekają, dopóki trwa. M-Lab prosi o najwyżej cztery testy dziennie.
monitors-field-load-duration = Obciążenie w każdą stronę
monitors-field-interval = Interwał
monitors-field-interval-unit = Jednostka interwału
monitors-unit-seconds = sekundy
monitors-unit-minutes = minuty
monitors-unit-hours = godziny
monitors-retention = Przechowywanie: surowe próbki 14 dni, potem agregaty 1-minutowe, 5-minutowe i godzinne.
monitors-invalid-target = Wpisz nazwę hosta lub adres, który ten typ przyjmuje.
monitors-invalid-port = Wpisz port od 1 do 65535.
monitors-invalid-count = Wpisz od 1 do 10 zapytań na cykl.
monitors-invalid-timeout = Wpisz limit czasu najwyżej 30 000 ms.
monitors-invalid-name = Wpisz poprawną nazwę DNS.
monitors-invalid-url = Wpisz adres URL zaczynający się od http:// lub https://.
monitors-invalid-hops = Wpisz od 1 do 64 przeskoków.
monitors-invalid-flows = Wpisz co najmniej 2 przepływy i 2 powtórzenia.
monitors-invalid-duration = Wpisz od 3 do 15 sekund.
monitors-invalid-interval = Ten interwał jest za krótki lub za długi dla tego typu monitora.
monitors-save = Zapisz
monitors-create = Utwórz monitor
monitors-revert = Cofnij zmiany
monitors-cancel = Anuluj
monitors-close = Zamknij
monitors-run-now = Uruchom teraz
monitors-delete = Usuń
monitors-delete-confirm = Usunąć razem z danymi?

## Szablony (DESIGN §10.1)

monitors-template-basic = Podstawowy
monitors-template-basic-description = Brama, dwa publiczne resolwery pingiem i DNS systemu: czy to sieć domowa, internet czy rozwiązywanie nazw?
monitors-template-gaming = Gry / wideo
monitors-template-gaming-description = Jitter do bramy i do internetu (pięć zapytań na cykl), czas zestawiania połączenia, test przepływów, który znajduje uszkodzoną ścieżkę wśród równoległych, oraz opóźnienie pod obciążeniem co 6 godzin (tworzone wyłączone: włącz je, gdy test prędkości ma Twoją zgodę).
monitors-template-remote-work = Praca zdalna
monitors-template-remote-work-description = Usługa Twojej firmy po nazwie: HTTPS, połączenie TCP i jego zapytanie DNS, a do tego łącze lokalne.
monitors-template-isp-complaint = Reklamacja u dostawcy
monitors-template-isp-complaint-description = Całą dobę, z gęstszym próbkowaniem: każdy odcinek ścieżki, MTR, test przepływów i adres publiczny, jako dowody dla dostawcy.
monitors-template-dns-protocols = Protokoły DNS
monitors-template-dns-protocols-description = Ten sam publiczny serwer przez UDP, TCP, DNS przez TLS i DNS przez HTTPS, obok DNS systemowego: pokazuje, kiedy jeden protokół jest filtrowany lub wolny, a pozostałe działają.
monitors-template-host = Nazwa hosta firmy
monitors-template-host-hint = Na przykład serwer VPN lub intranetu.
monitors-template-missing-bufferbloat = Bufferbloat nie jest jeszcze mierzony; pojawi się w kolejnej wersji.
monitors-template-missing-weekly-report = Raport tygodniowy pojawi się w kolejnej wersji; monitory już teraz zbierają do niego dane.
monitors-template-existing = Monitor, który już masz dla tego samego celu i z tymi samymi ustawieniami, nie jest dodawany drugi raz. Jeśli Twój działa z innym interwałem albo jest wyłączony, zostaje bez zmian, chyba że zaznaczysz go powyżej. Wszystkie nowe monitory startują od razu.
monitors-template-have = już jest
monitors-template-yours =
    { $enabled ->
        [on] Masz go co { $interval }.
       *[off] Masz go co { $interval }, wyłączony.
    }
monitors-template-adopt =
    { $enabled ->
        [on] Zmień na co { $interval }
       *[off] Zmień na co { $interval } i włącz
    }
monitors-template-apply = Dodaj te monitory
monitors-template-added =
    { $count ->
        [one] Dodano jeden monitor.
        [few] Dodano { $count } monitory.
       *[many] Dodano { $count } monitorów.
    }
monitors-template-updated =
    { $count ->
        [one] Zmieniono jeden istniejący monitor.
        [few] Zmieniono { $count } istniejące monitory.
       *[many] Zmieniono { $count } istniejących monitorów.
    }
monitors-template-nothing = Masz już wszystkie te monitory.

## Alerty (S17, ADR 022). Powiadomienia tworzy Rust.

monitors-alert-auto-name = { $kind } { $target }
monitors-alert-raised-title = Alert: { $monitor }
monitors-alert-body-failures = Przekroczenia czasu i błędy powyżej { $threshold } % przez { $minutes } min (najgorsza minuta: { $peak } %).
monitors-alert-body-latency-p50 = Mediana opóźnienia powyżej { $threshold } ms przez { $minutes } min (najgorsza minuta: { $peak } ms).
monitors-alert-body-latency-p95 = 95. percentyl opóźnienia powyżej { $threshold } ms przez { $minutes } min (najgorsza minuta: { $peak } ms).
monitors-alert-body-signal-p50 = Mediana sygnału Wi-Fi poniżej { $threshold } dBm przez { $minutes } min (najgorsza minuta: { $peak } dBm).
monitors-alert-diagnosing = Uruchomiono pełną diagnostykę.
monitors-alert-cleared-title = Rozwiązane: { $monitor }
monitors-alert-cleared-body = Problem trwał { $minutes } min.

## Reguły alertów w edytorze (S17)

monitors-alert-title = Alerty
monitors-alert-add = Dodaj alert
monitors-alert-none = Brak alertów. Reguła powiadamia, gdy problem trwa, a nie przy pojedynczym skoku.
monitors-alert-save-first = Zapisz monitor, aby dodać alerty.
monitors-alert-metric-failures = Przekroczenia czasu i błędy
monitors-alert-metric-latency-p50 = Mediana opóźnienia
monitors-alert-metric-latency-p95 = 95. percentyl opóźnienia
monitors-alert-metric-signal-p50 = Sygnał Wi-Fi (mediana RSSI)
monitors-alert-field-metric = Gdy
monitors-alert-field-threshold = przekracza ({ $unit })
monitors-alert-field-trigger = przez (minuty)
monitors-alert-field-clear = wyłącz po (minuty)
monitors-alert-field-notify = Powiadomienie systemowe
monitors-alert-field-diagnose = Uruchom pełną diagnostykę
monitors-alert-hysteresis-hint = Włącza się po { $trigger } kolejnych zmierzonych minutach powyżej progu, wyłącza po { $clear } poniżej. Minuty bez pomiarów (uśpienie, pauza) nie liczą się do żadnej z tych wartości.
monitors-alert-invalid-threshold = Podaj próg od 0 do poniżej 100 % (lub 60 000 ms).
monitors-alert-invalid-minutes = Podaj od 1 do 120 minut.
monitors-alert-save = Zapisz alert
monitors-alert-edit = Zmień alert
monitors-alert-delete = Usuń alert
monitors-alert-summary = { $metric } > { $threshold } { $unit } przez { $trigger } min → { $actions } (wyłącza się po { $clear } min)
monitors-alert-action-notify = powiadomienie systemowe
monitors-alert-action-diagnose = pełna diagnostyka
monitors-alert-action-timeline = tylko oś czasu
monitors-alert-phase-ok = OK
monitors-alert-phase-pending = Obserwacja
monitors-alert-phase-raised = Alert
monitors-alert-phase-clearing = Wygasa
monitors-alert-active-since = Od { $time }
monitors-export-latency = Eksportuj wykres opóźnienia
monitors-export-failures = Eksportuj wykres niepowodzeń
