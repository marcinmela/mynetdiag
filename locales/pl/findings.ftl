# Wnioski silnika diagnozy (lagtrail-diagnosis, ADR 014), wspólne dla wiersza poleceń i aplikacji.
#
# Każdy wniosek ma tytuł i tekst „-detail”. Tekst może używać faktów diagnozy jako zmiennych,
# nazwanych jak w komunikatach „diag-fact-” poniżej (np. { $flow_dead }). Liczby i numery przeskoków
# są liczbami; udziały („40%”) i wartości p („2·10⁻²⁴”) przychodzą już sformatowane.

## Poziomy pewności (DESIGN §8.3)

diag-level-certain = pewne
diag-level-strong = mocne
diag-level-circumstantial = poszlakowe
diag-level-cannot-determine = nie do ustalenia z tego komputera

## Odcinki ścieżki (DESIGN §8.1)

diag-segment-computer = ten komputer
diag-segment-local-link = Wi-Fi lub kabel
diag-segment-router-lan = router (sieć lokalna)
diag-segment-router-wan-nat = router (strona internetu, NAT)
diag-segment-isp = dostawca internetu
diag-segment-internet = internet za dostawcą
diag-segment-services = usługi (DNS)

## Wnioski: przebieg skanu

diag-run-invalidated = Sieć zmieniła się w trakcie skanu
diag-run-invalidated-detail = Wyniki mogłyby pochodzić z dwóch różnych sieci, więc żadnego nie użyto.
diag-no-measurements = Nic nie zmierzono
diag-no-measurements-detail = Nie udało się na czas odczytać stanu sieci lokalnej.
diag-run-incomplete = Skan nie dobiegł końca
diag-run-incomplete-detail = Poniższe wnioski opierają się na części testów i nigdy nie są więcej niż mocne.
diag-watchdog-fired = Niektóre pomiary trzeba było przerwać
diag-watchdog-fired-detail = Zegar bezpieczeństwa zatrzymał sondy, które przekroczyły swój limit (liczba: { $watchdog_overruns }). Poniższe wnioski nigdy nie są więcej niż mocne.

## Wnioski: uprawnienia

diag-local-network-blocked = macOS blokuje tej aplikacji dostęp do sieci lokalnej
diag-local-network-blocked-detail = Testy routera pominięto. To kwestia uprawnienia, a nie usterka sieci.
diag-probes-blocked = System odmówił wysłania części sond
diag-probes-blocked-detail = Nie wysłano sond z braku uprawnienia (liczba: { $probes_blocked }). Nie są liczone jako straty.

## Wnioski: połączenie lokalne

diag-no-connection = Brak połączenia z siecią
diag-no-connection-detail = Ten komputer nie ma aktywnego interfejsu sieciowego z bramą domyślną.
diag-through-vpn = Cały ruch idzie przez VPN
diag-through-vpn-detail = Wszystko poza tym komputerem zmierzono przez tunel VPN, więc „dostawca internetu” obejmuje tu także VPN.

## Wnioski: router

diag-gateway-unreachable = Router nie odpowiada, ani nic za nim
diag-gateway-unreachable-detail = Router nie odpowiedział na żaden z pingów (wysłano: { $gateway_sent }) i nie odpowiedział też żaden cel w internecie.
diag-gateway-loss = Pakiety giną między tym komputerem a routerem
diag-gateway-loss-detail = Utracono { $gateway_loss } pingów do routera (odpowiedzi: { $gateway_answered } z { $gateway_sent }).
diag-gateway-ignores-ping = Router nie odpowiada na pingi
diag-gateway-ignores-ping-detail = Router zignorował pingi (wysłano: { $gateway_sent }), a mimo to internet jest przez niego osiągalny. Wiele routerów tak robi; to nie usterka.

## Wnioski: internet

diag-internet-unreachable = Internet jest nieosiągalny
diag-internet-unreachable-detail = Żaden z celów w internecie (liczba: { $internet_targets }) nie odpowiedział na żadną sondę.
diag-traffic-restricted = Dostęp do internetu jest ograniczony
diag-traffic-restricted-detail = DNS działa, ale połączenia z internetem zostały odrzucone (liczba: { $tcp_refused }). Tak zachowuje się sieć, która chce, żeby się zalogować (captive portal), albo zapora.
diag-icmp-filtered = Niektóre cele nie odpowiadają na ping, ale są osiągalne
diag-icmp-filtered-detail = Cele, które zignorowały każdy ping, odpowiedziały na inne sondy (liczba: { $icmp_filtered_targets }). Ping jest filtrowany po drodze; to nie jest utracony ruch.

## Wnioski: straty

diag-flow-dependent-loss = Straty zależne od przepływu
diag-flow-dependent-loss-detail = Część połączeń (przepływów) nigdy nie dostała odpowiedzi, a pozostałe dostawały ją zawsze (martwe przepływy: { $flow_dead }). Losowe straty tak nie wyglądają (p = { $flow_p_value }). Zawodzi wszystko, co trafi na takie połączenie, także DNS.
diag-loss-on-this-computer = Odpowiedzi docierają i giną na tym komputerze
diag-loss-on-this-computer-detail = Interfejs sieciowy odbiera odpowiedzi martwych połączeń, ale nie trafiają one do aplikacji: może je odrzucać zapora, VPN lub oprogramowanie zabezpieczające na tym komputerze.
diag-replies-lost = Odpowiedzi nie wracają
diag-replies-lost-detail = Pakiety martwego połączenia docierają do ostatniego routera przed celem, ale żadna odpowiedź nie dociera do tego komputera. Odpowiedzi giną w drodze powrotnej albo żądania są odrzucane przez ten ostatni router lub przez cel.
diag-path-ends-after-hop = Martwe połączenia nie docierają dalej niż do przeskoku { $direction_path_ends_after }
diag-path-ends-after-hop-detail = Martwe połączenie dostaje odpowiedzi do przeskoku { $direction_path_ends_after }, a działające idzie dalej. Jego pakiety albo odpowiedzi o nich giną za tym przeskokiem.
diag-loss-before-this-computer = Dla martwych połączeń nic nie wraca
diag-loss-before-this-computer-detail = Żadna odpowiedź nie dociera do interfejsu sieciowego. Pakiety giną przed tym komputerem, w jedną albo w drugą stronę.
diag-direction-undetermined = Nie udało się zmierzyć kierunku strat
diag-direction-undetermined-detail = Liczniki interfejsu były zbyt zaszumione albo nie dało się ich odczytać.
diag-router-or-isp = Router czy dostawca internetu: z tego komputera nie da się ich odróżnić
diag-router-or-isp-detail = Strona internetowa routera (NAT) i sieć dostawcy wyglądają z tego komputera tak samo. Rozróżni je połączenie bez routera albo restart routera po zapisaniu dowodów.
diag-icmp-split-into-flows = Pingi do niektórych adresów zawsze zawodzą
diag-icmp-split-into-flows-detail = Część adresów nigdy nie odpowiedziała na ping, a inne odpowiadały zawsze (adresy bez odpowiedzi: { $icmp_silent_targets }). Pingi też dzielą się na przepływy, więc to te same straty zależne od przepływu, a nie wyłączony serwer.
diag-random-loss = Losowe straty pakietów
diag-random-loss-detail = Sondy giną od czasu do czasu na wszystkich połączeniach jednakowo, a nie na wybranych.
diag-loss-starts-at-hop = Straty zaczynają się na przeskoku { $loss_from_hop }
diag-loss-starts-at-hop-detail = Przeskoki przed { $loss_from_hop } odpowiadają na każdą sondę; od tego przeskoku aż do celu brakuje odpowiedzi.
diag-hop-rate-limited = Router ogranicza odpowiedzi dla traceroute
diag-hop-rate-limited-detail = Routery na ścieżce pomijają część odpowiedzi, a dalsze odpowiadają (liczba: { $rate_limited_hops }): ograniczają odpowiedzi, które same wysyłają. To nie są straty.
diag-silent-hops = Router na ścieżce nigdy nie odpowiada traceroute
diag-silent-hops-detail = Routery nigdy nie odpowiadają, choć dalsze tak (liczba: { $silent_hops }). Przekazują ruch, ale nie odpowiadają na traceroute. To nie są straty.

## Wnioski: opóźnienie pod obciążeniem (test prędkości, S22)

diag-bufferbloat = Opóźnienie rośnie pod obciążeniem (bufferbloat)
diag-bufferbloat-detail = Gdy łącze było zajęte, pakiety wracały o { $load_increase } później niż na wolnym łączu. Kolejka w routerze lub modemie się zapełnia: rozmowy, gry i strony zwalniają, gdy ktoś coś pobiera lub wysyła.
diag-loss-under-load = Pakiety giną tylko pod obciążeniem
diag-loss-under-load-detail = Pod obciążeniem zginęło { $load_loss } pakietów pomiaru opóźnienia, a na wolnym łączu prawie żaden. Pod obciążeniem przepełnia się kolejka (przeciążenie); to nie są losowe straty na łączu.
diag-low-latency-under-load = Opóźnienie pod obciążeniem pozostaje niskie
diag-low-latency-under-load-detail = Gdy łącze było zajęte, opóźnienie wzrosło tylko o { $load_increase }: bufferbloatu nie ma.
diag-load-not-measured = Nie udało się zmierzyć opóźnienia pod obciążeniem
diag-load-not-measured-detail = Podczas testu odpowiedziało tylko { $load_answered } pakietów pomiaru opóźnienia, za mało do porównania z wolnym łączem. Prędkości są wiarygodne; ocena bufferbloatu jest nieznana.

## Wnioski: DNS

diag-system-dns-failing = Serwer DNS tej sieci nie odpowiada
diag-system-dns-failing-detail = Serwery DNS, których używa ten komputer, nie odpowiedziały na żadne zapytanie, a publiczne serwery DNS tak.
diag-one-dns-server-failing = Jeden serwer DNS nie odpowiada
diag-one-dns-server-failing-detail = Część serwerów DNS tego komputera nie odpowiedziała na żadne zapytanie, a pozostałe tak (liczba: { $system_dns_failing }).
diag-dns-blocked = DNS w ogóle nie działa
diag-dns-blocked-detail = Nie odpowiedziały ani serwery DNS sieci, ani publiczne, choć internet jest osiągalny. DNS jest blokowany lub filtrowany po drodze.
diag-dns-intercepted = Zapytania DNS są przechwytywane po drodze
diag-dns-intercepted-detail = Na zapytania DNS do publicznego serwera odpowiedziano na przeskoku { $dns_answered_at_hop }, wcześniej, niż ping dociera do tego serwera. Coś po drodze odpowiada na DNS w jego zastępstwie.
diag-dns-plain-blocked = Zwykły DNS jest blokowany, szyfrowany działa
diag-dns-plain-blocked-detail =
    { $dns_plain_blocked ->
        [one] Publiczny serwer DNS nie odpowiedział na zwykłe zapytania DNS (port 53), ale odpowiedział na te same zapytania przez połączenie szyfrowane (DNS przez TLS, HTTPS lub QUIC). Coś po drodze filtruje port 53.
        [few] { $dns_plain_blocked } publiczne serwery DNS nie odpowiedziały na zwykłe zapytania DNS (port 53), ale odpowiedziały na te same zapytania przez połączenie szyfrowane (DNS przez TLS, HTTPS lub QUIC). Coś po drodze filtruje port 53.
       *[other] { $dns_plain_blocked } publicznych serwerów DNS nie odpowiedziało na zwykłe zapytania DNS (port 53), ale odpowiedziało na te same zapytania przez połączenie szyfrowane (DNS przez TLS, HTTPS lub QUIC). Coś po drodze filtruje port 53.
    }
diag-dns-encrypted-blocked = Szyfrowany DNS jest blokowany w tej sieci
diag-dns-encrypted-blocked-detail = Publiczny serwer DNS odpowiedział na zwykłe zapytania DNS, ale nie na te same zapytania przez DNS przez TLS, HTTPS lub QUIC. Wiele sieci firmowych i hotelowych filtruje szyfrowany DNS. To nie jest usterka połączenia, ale przeglądarka lub system ustawione tylko na szyfrowany DNS nie rozwiążą tu nazw.
diag-dns-redirected = Na zapytania DNS odpowiada inny serwer
diag-dns-redirected-detail = Zwykłe zapytanie DNS do publicznego serwera i to samo zapytanie wysłane do niego przez połączenie szyfrowane nie dostały takiej samej odpowiedzi: zwykła odpowiedź wskazała kogoś innego albo odpowiedź przyszła tylko na zapytanie szyfrowane. Coś po drodze (router lub dostawca) odpowiada na porcie 53 w imieniu serwera; do serwera dotarło tylko zapytanie szyfrowane.
diag-nxdomain-rewritten = Serwer DNS odpowiada na nazwy, które nie istnieją
diag-nxdomain-rewritten-detail = Serwer DNS tego komputera podał adres dla nazw, które nie istnieją, zamiast odpowiedzieć, że ich nie ma (NXDOMAIN). Literówki prowadzą wtedy do strony wyszukiwania lub reklam, a niektóre programy biorą brakujący serwer za działający.
diag-dns-answers-late = Serwer DNS odpowiada za późno
diag-dns-answers-late-detail = Serwer DNS tego komputera odpowiedział na { $system_dns_late ->
        [one] jedno zapytanie
        [few] { $system_dns_late } zapytania
       *[other] { $system_dns_late } zapytań
    } dopiero po upływie limitu czasu jednej sekundy. Programy, które nie czekają tak długo, uznają te nazwy za nieosiągalne; strony ładują się wtedy wolno albo czasem wcale.
diag-dns-uncached-slow = Nowe nazwy są rozwiązywane wolno
diag-dns-uncached-slow-detail = Serwer DNS tego komputera szybko odpowiada na nazwy, które dopiero co sprawdzał ({ $system_dns_cached_ms }), ale wolno na nazwy, których jeszcze nie widział ({ $system_dns_uncached_ms }). Własne zapytania serwera w internecie są wolne; pierwsza wizyta na stronie na nie czeka.
diag-dns-large-answers-lost = Duże odpowiedzi DNS giną
diag-dns-large-answers-lost-detail = Małe odpowiedzi DNS docierają przez UDP, a duża dociera przez TCP, ale ta sama duża odpowiedź przez UDP nie dociera nigdy. Coś po drodze odrzuca pakiety pofragmentowane lub duże. Odpowiedzi podpisane (DNSSEC) i długie mogą wtedy zawodzić.
diag-dns-tcp-fallback-broken = Nie da się pobrać skróconych odpowiedzi DNS
diag-dns-tcp-fallback-broken-detail = Serwer DNS skrócił dużą odpowiedź i poprosił o pobranie jej przez TCP, ale DNS przez TCP nie zadziałał. Nazwy z długimi odpowiedziami mogą się wtedy nie rozwiązywać.
diag-dnssec-not-validated = Serwer DNS nie sprawdza DNSSEC
diag-dnssec-not-validated-detail = Serwer DNS tego komputera podał adres dla nazwy testowej z celowo uszkodzonym podpisem DNSSEC. Nie sprawdza podpisów, więc nie zauważyłby podrobionej odpowiedzi. Tak działają serwery wielu dostawców; to nie jest usterka połączenia.
diag-captive-portal = Między tym komputerem a internetem jest strona logowania
diag-captive-portal-detail = Standardowe sprawdzenie łączności, które zwykle dostaje pustą odpowiedź, dostało inną stronę albo przekierowanie. Sieć pokazuje stronę logowania lub regulaminu (hotel, lotnisko, kawiarnia) i do czasu akceptacji przepuszcza niewiele.
diag-ipv6-broken = IPv6 jest skonfigurowany, ale nie działa
diag-ipv6-broken-detail = Ten komputer ma trasę IPv6, ale żadne połączenie przez IPv6 się nie otworzyło, a ta sama usługa odpowiedziała przez IPv4. Programy próbują najpierw IPv6 i czekają, zanim przejdą na IPv4, więc strony mogą otwierać się wolno.
diag-ipv6-slower = IPv6 jest wolniejszy niż IPv4
diag-ipv6-slower-detail = Połączenia przez IPv6 trwały o { $ipv6_slower_ms } dłużej niż te same połączenia przez IPv4. Obie wersje idą różnymi trasami; programy, które wolą IPv6, dostają wolniejszą.
diag-cgnat = Dostawca dzieli adres publiczny między klientów (NAT operatorski)
diag-cgnat-detail = Strona internetowa routera ma adres z zakresu, którego dostawcy używają za własnym NAT-em (100.64.0.0/10). Połączenia przychodzące (przekierowanie portów, hosting, niektóre gry i rozmowy) nie dotrą do tej sieci. To nie jest usterka połączenia.
diag-double-nat = Adresy tłumaczą dwa routery (podwójny NAT)
diag-double-nat-detail = Router podaje adres prywatny po stronie internetu, więc adresy tłumaczy też inne urządzenie (często modem dostawcy). Przekierowanie portów i niektóre gry oraz rozmowy wymagają ustawień w obu; tryb mostu w urządzeniu dostawcy tego unika.
diag-router-dns-slow = Serwer DNS routera jest wolny
diag-router-dns-slow-detail = Router odpowiada na DNS w { $router_dns_ms }, kilka razy wolniej niż publiczny serwer DNS. Urządzenia, które używają routera jako DNS, czekają dłużej na każdą nową nazwę.
diag-router-dns-failing = Serwer DNS routera gubi zapytania
diag-router-dns-failing-detail = Własny serwer DNS routera nie odpowiedział na { $router_dns_lost ->
        [few] { $router_dns_lost } zapytania
       *[other] { $router_dns_lost } zapytań
    }, choć na inne odpowiedział. Urządzenia, które używają routera jako DNS, co jakiś czas nie mogą rozwiązać nazw.
diag-tls-intercepted = Bezpieczne połączenia są przechwytywane
diag-tls-intercepted-detail = Strony przedstawiły certyfikaty, którym ten komputer nie ufa, więc coś między nimi a tym komputerem odszyfrowuje bezpieczne połączenia: oprogramowanie zabezpieczające na tym komputerze albo filtr sieci firmowej lub publicznej. Przeglądarki pokazują ostrzeżenia o certyfikatach.
diag-pmtu-black-hole = Duże pakiety giną po drodze (czarna dziura MTU)
diag-pmtu-black-hole-detail = Połączenie się otworzyło i małe pobieranie zadziałało, ale duże z tego samego serwera stanęło. Pakiety większe, niż pozwala któreś łącze po drodze, są odrzucane bez komunikatu, który kazałby nadawcy je zmniejszyć. Niektóre strony i pobierania się zawieszają, a inne działają.
diag-quic-blocked = QUIC (HTTP/3) jest blokowany w tej sieci
diag-quic-blocked-detail = Serwer odpowiedział przez TCP, ale nie przez QUIC na porcie UDP 443. Przeglądarki przechodzą na TCP, więc strony się otwierają; to filtr sieci, nie usterka.
diag-ports-blocked = Niektóre porty wychodzące są blokowane
diag-ports-blocked-detail = { $ports_filtered ->
        [one] Jeden port nie odpowiedział pod adresem, pod którym inne porty się otworzyły.
        [few] { $ports_filtered } porty nie odpowiedziały pod adresem, pod którym inne porty się otworzyły.
       *[other] { $ports_filtered } portów nie odpowiedziało pod adresem, pod którym inne porty się otworzyły.
    } Sieć je filtruje; usługi, które ich potrzebują (na przykład DNS przez TLS na 853, VPN), tu nie zadziałają.

## Wnioski: radio (Wi-Fi, S20)

diag-weak-wifi-signal = Słaby sygnał Wi-Fi
diag-weak-wifi-signal-detail = Sygnał jest słabszy niż −75 dBm albo mniej niż 15 dB ponad szumem. Należy się spodziewać utraconych i powtarzanych pakietów oraz mniejszej prędkości. Pomoże zbliżenie się do routera, inny kanał lub pasmo albo kabel.
diag-loss-on-wifi-link = Straty są prawdopodobnie na Wi-Fi
diag-loss-on-wifi-link-detail = { $gateway_loss } pingów do routera zginęło przy słabym sygnale Wi-Fi. Prawdopodobnym miejscem jest radio między tym komputerem a routerem; rozstrzygnie to kabel do tego samego routera.
diag-slow-wifi-link = Połączenie Wi-Fi z routerem jest wolne
diag-slow-wifi-link-detail = Nawet najszybszy ping do routera trwał { $gateway_rtt_min } ms (mediana { $gateway_rtt_median } ms); przez kabel router odpowiada w około milisekundę. Prawdopodobnie kanał jest zajęty lub zaszumiony albo router wolno odpowiada na pingi. Kabel do tego samego routera pozwoli to rozróżnić.
diag-wifi-power-save = Wi-Fi oszczędza energię między pakietami
diag-wifi-power-save-detail = Router odpowiadał w { $gateway_rtt_min } ms, a mimo to { $gateway_slow_share } pingów czekało 20 ms lub dłużej. To typowy obraz oszczędzania energii przez Wi-Fi: radio usypia między sygnałami nawigacyjnymi routera. Opóźnia to pierwsze pakiety po przerwie, co mogą zauważyć rozmowy i gry; nie są to straty ani usterka sieci.
diag-wifi-roamed-during-run = Komputer zmienił punkt dostępowy w trakcie skanu
diag-wifi-roamed-during-run-detail = W trakcie skanu komputer przełączył się na inny punkt dostępowy tej samej sieci Wi-Fi (węzeł mesh, wzmacniacz lub drugie pasmo). Straty z tej chwili mogą wynikać z samego przełączenia.

## Wnioski: werdykt

diag-no-problem-found = Nie znaleziono problemu
diag-no-problem-found-detail = Router, cele w internecie, test przepływów i DNS zachowywały się normalnie. Problemy, które pojawiają się i znikają, wymagają monitorowania w czasie. Bufferbloat, MTU ścieżki i blokada QUIC nie są częścią tego skanu.

## Następne kroki

diag-next-repeat-scan = Uruchom skan ponownie w stabilnej sieci.
diag-next-grant-local-network = Zezwól na dostęp do sieci lokalnej w Ustawieniach systemowych → Prywatność i ochrona → Sieć lokalna.
diag-next-allow-icmp = Pozwól temu użytkownikowi wysyłać pingi (Linux: net.ipv4.ping_group_range).
diag-next-check-connection = Sprawdź kabel lub połączenie Wi-Fi oraz to, czy sieć przydziela temu komputerowi adres.
diag-next-try-cable = Porównaj z połączeniem kablowym zamiast Wi-Fi.
diag-next-restart-router = Zrestartuj router, po zapisaniu dowodów (restart może usunąć problem razem z jego przyczyną).
diag-next-bypass-router = Podłącz komputer do dostawcy bez routera, żeby odróżnić router od dostawcy.
diag-next-try-other-network = Porównaj z inną siecią, na przykład z hotspotem w telefonie.
diag-next-check-this-computer = Sprawdź zaporę, VPN i oprogramowanie zabezpieczające na tym komputerze.
diag-next-contact-isp = Zgłoś problem dostawcy internetu, razem z tymi dowodami.
diag-next-log-in-to-network = Otwórz stronę w przeglądarce i zaloguj się do sieci, jeśli pojawi się taka prośba.
diag-next-change-dns-server = Użyj innego serwera DNS.
diag-next-use-encrypted-dns = Włącz szyfrowany DNS (DNS przez HTTPS lub TLS) w systemie lub w przeglądarce.
diag-next-check-bufferbloat = Uruchom test prędkości (Narzędzia), aby sprawdzić, czy opóźnienie rośnie pod obciążeniem (bufferbloat).
diag-next-enable-sqm = Włącz w routerze inteligentne zarządzanie kolejką (SQM, na przykład fq_codel lub CAKE), ustawione nieco poniżej prędkości łącza.
diag-next-repeat-speed-test = Powtórz test prędkości, gdy nic innego nie korzysta z łącza.
diag-next-enable-monitoring = Obserwuj połączenie dalej za pomocą monitorów.
diag-next-move-closer = Zbliż się do routera lub punktu dostępowego albo przestaw go w bardziej otwarte miejsce.
diag-next-check-wifi-channel = Sprawdź otoczenie radiowe na karcie Wi-Fi: inny kanał lub pasmo może być mniej zajęte.

## Dowody („Skąd to wiemy?”)
# $value to wartość faktu: liczba, sformatowany udział lub wartość p albo „true”/„false”.

diag-fact-run-invalidated = Sieć zmieniła się w trakcie skanu
diag-fact-no-fingerprint = Nie udało się odczytać stanu sieci lokalnej
diag-fact-run-incomplete =
    { $value ->
        [true] Skan nie dobiegł końca
       *[false] Skan dobiegł końca
    }
diag-fact-watchdog-overruns = Sondy zatrzymane przez zegar bezpieczeństwa: { $value }
diag-fact-local-network-denied =
    { $value ->
        [true] Uprawnienie do sieci lokalnej: odmowa
       *[false] Uprawnienie do sieci lokalnej: bez odmowy
    }
diag-fact-gateway-skipped-for-permission = Testy routera pominięte z powodu uprawnienia
diag-fact-probes-blocked = Sondy odrzucone przez system: { $value }
diag-fact-has-interface =
    { $value ->
        [true] Aktywny interfejs sieciowy: jest
       *[false] Aktywny interfejs sieciowy: brak
    }
diag-fact-has-gateway =
    { $value ->
        [true] Brama domyślna: jest
       *[false] Brama domyślna: brak
    }
diag-fact-vpn-full-tunnel =
    { $value ->
        [true] VPN przenosi cały ruch
       *[false] Żaden VPN nie przenosi całego ruchu
    }
diag-fact-gateway-sent = Pingi do routera: { $value }
diag-fact-gateway-answered = Odpowiedzi routera: { $value }
diag-fact-gateway-loss = Utracone w drodze do routera: { $value }
diag-fact-internet-targets = Sprawdzone cele w internecie: { $value }
diag-fact-internet-targets-reached = Cele w internecie, które odpowiedziały: { $value }
diag-fact-internet-sent = Sondy do celów, które odpowiadają: { $value }
diag-fact-internet-loss = Utracone z tych sond: { $value }
diag-fact-icmp-silent-targets = Cele, które nie odpowiedziały na żaden ping: { $value }
diag-fact-icmp-filtered-targets = Z nich osiągalne innymi sondami: { $value }
diag-fact-tcp-answered = Nawiązane połączenia (TCP 443): { $value }
diag-fact-tcp-refused = Odrzucone połączenia (TCP 443): { $value }
diag-fact-path-beyond-gateway =
    { $value ->
        [true] Traceroute dostał odpowiedzi zza routera
       *[false] Traceroute nie dostał odpowiedzi zza routera
    }
diag-fact-system-dns-servers = Sprawdzone serwery DNS tego komputera: { $value }
diag-fact-system-dns-failing = Z nich bez żadnej odpowiedzi: { $value }
diag-fact-system-dns-all-failing =
    { $value ->
        [true] Żaden serwer DNS tego komputera nie odpowiedział
       *[false] Serwery DNS tego komputera odpowiadały
    }
diag-fact-system-dns-loss = Utracone zapytania do serwerów DNS tego komputera: { $value }
diag-fact-public-dns-answered = Zapytania, na które odpowiedziały publiczne serwery DNS: { $value }
diag-fact-public-dns-loss = Utracone zapytania do publicznych serwerów DNS: { $value }
diag-fact-flow-flows = Sprawdzone przepływy: { $value }
diag-fact-flow-dead = Martwe przepływy (bez żadnej odpowiedzi): { $value }
diag-fact-flow-dead-share = Udział martwych przepływów: { $value }
diag-fact-flow-consistency = Przepływy, które działają zawsze albo nigdy: { $value }
diag-fact-flow-p-value = Szansa na taki wynik przy losowych stratach: p = { $value }
diag-fact-flow-protocols = Protokoły ze stratami zależnymi od przepływu: { $value }
diag-fact-flow-loss = Utracone próby w teście przepływów: { $value }
diag-fact-flow-dependent =
    { $value ->
        [true] Test przepływów: straty zależne od przepływu
       *[false] Test przepływów: brak zależności od przepływu
    }
diag-fact-flow-random =
    { $value ->
        [true] Test przepływów: losowe straty
       *[false] Test przepływów: brak losowych strat
    }
diag-fact-flow-all-dead-groups = Protokoły całkowicie ignorowane przez cel: { $value }
diag-fact-destination-loss = Utracone odpowiedzi celu (MTR): { $value }
diag-fact-loss-from-hop = Straty zaczynają się na przeskoku: { $value }
diag-fact-rate-limited-hops = Routery ograniczające odpowiedzi: { $value }
diag-fact-silent-hops = Routery, które nigdy nie odpowiadają: { $value }
diag-fact-dns-hops-shorter = DNS odpowiedział o tyle przeskoków wcześniej niż ping: { $value }
diag-fact-dns-answered-at-hop = DNS odpowiedział na przeskoku: { $value }
diag-fact-dead-flow-reach = Martwy przepływ dostał odpowiedzi do przeskoku: { $value }
diag-fact-rx-ratio = Licznik interfejsu, martwe przepływy wobec działających: { $value }
diag-fact-direction-on-this-computer = Odpowiedzi docierają do interfejsu sieciowego
diag-fact-direction-replies-lost = Żadna odpowiedź nie dociera do interfejsu; żądania docierają do ostatniego routera
diag-fact-direction-path-ends-after = Żadna odpowiedź nie dociera do interfejsu; martwy przepływ kończy się po przeskoku { $value }
diag-fact-direction-before-this-computer = Żadna odpowiedź nie dociera do interfejsu sieciowego
diag-fact-direction-undetermined = Nie udało się zmierzyć kierunku strat
diag-fact-on-wifi =
    { $value ->
        [true] Połączenie przez Wi-Fi
       *[false] Połączenie nie przez Wi-Fi
    }
diag-fact-wifi-rssi = Sygnał Wi-Fi (RSSI): { $value } dBm
diag-fact-wifi-snr = Sygnał ponad szumem (SNR): { $value } dB
diag-fact-wifi-roamed =
    { $value ->
        [true] Inny punkt dostępowy w trakcie skanu
       *[false] Ten sam punkt dostępowy przez cały skan
    }
diag-fact-gateway-rtt-min = Najszybszy ping do routera: { $value } ms
diag-fact-gateway-rtt-median = Mediana pingu do routera: { $value } ms
diag-fact-gateway-rtt-max = Najwolniejszy ping do routera: { $value } ms
diag-fact-gateway-slow-share = Pingi do routera trwające 20 ms lub dłużej: { $value }
diag-fact-dns-plain-blocked = Publiczne serwery DNS dostępne tylko przez szyfrowany DNS: { $value }
diag-fact-dns-encrypted-blocked = Publiczne serwery DNS dostępne tylko przez zwykły DNS: { $value }
diag-fact-dns-tcp-failing = Serwery DNS odpowiadające przez UDP, ale nie przez TCP: { $value }
diag-fact-system-dns-cached-ms = Sprawdzenie nazwy z pamięci podręcznej: { $value }
diag-fact-system-dns-uncached-ms = Sprawdzenie nazwy spoza pamięci podręcznej: { $value }
diag-fact-system-dns-uncached-extra-ms = Dodatkowy czas dla nazwy spoza pamięci podręcznej: { $value }
diag-fact-system-dns-late = Odpowiedzi DNS po limicie czasu: { $value }
diag-fact-system-dns-late-share = Udział odpowiedzi DNS po limicie czasu: { $value }
diag-fact-dns-redirected = Serwery DNS, za które zwykłe odpowiedzi dał ktoś inny: { $value }
diag-fact-dns-identity-plain-failed = Serwery DNS, które odpowiedziały na pytanie „kim jesteś?” tylko przez połączenie szyfrowane: { $value }
diag-fact-system-dns-nxdomain-rewritten = Nieistniejące nazwy, którym podano adres: { $value }
diag-fact-public-dns-nxdomain-kept = Nieistniejące nazwy poprawnie obsłużone przez serwery publiczne: { $value }
diag-fact-system-dns-not-validating = Serwery DNS tego komputera niesprawdzające DNSSEC: { $value }
diag-fact-public-dns-validating = Publiczne serwery DNS sprawdzające DNSSEC: { $value }
diag-fact-dns-large-udp-lost = Serwery DNS, których duże odpowiedzi giną przez UDP: { $value }
diag-fact-dns-tcp-fallback-broken = Serwery DNS, których skróconych odpowiedzi nie da się pobrać przez TCP: { $value }
diag-fact-router-wan-cgnat =
    { $value ->
        [true] Strona internetowa routera ma adres współdzielony (NAT operatorski)
       *[false] Strona internetowa routera nie ma adresu współdzielonego
    }
diag-fact-router-wan-private =
    { $value ->
        [true] Strona internetowa routera ma adres prywatny
       *[false] Strona internetowa routera nie ma adresu prywatnego
    }
diag-fact-trace-cgnat-hop =
    { $value ->
        [true] Router za Twoim odpowiedział z adresu współdzielonego (NAT operatorski)
       *[false] Żaden router za Twoim nie odpowiedział z adresu współdzielonego
    }
diag-fact-router-dns-answered = Zapytania, na które odpowiedział serwer DNS routera: { $value }
diag-fact-router-dns-lost = Zapytania bez odpowiedzi serwera DNS routera: { $value }
diag-fact-router-dns-ms = Czas serwera DNS routera: { $value }
diag-fact-router-dns-slower-ms = Wolniej niż najszybszy publiczny serwer DNS o: { $value }
diag-fact-router-dns-ratio = Czas DNS routera w porównaniu z najszybszym publicznym: { $value }
diag-fact-large-transfer-stalled =
    { $value ->
        [true] Duże pobieranie stanęło, choć małe zadziałało
       *[false] Duże pobieranie dotarło w całości
    }
diag-fact-ipv6-route =
    { $value ->
        [true] Ten komputer ma trasę IPv6
       *[false] Ten komputer nie ma trasy IPv6
    }
diag-fact-ipv4-answered = Połączenia przez IPv4, które się otworzyły: { $value }
diag-fact-ipv6-answered = Połączenia przez IPv6, które się otworzyły: { $value }
diag-fact-ipv6-slower-ms = IPv6 wolniejszy od IPv4 o: { $value }
diag-fact-https-certificate-rejected = Strony, których certyfikat nie został przyjęty: { $value }
diag-fact-quic-blocked = Serwery dostępne przez TCP, ale nie przez QUIC: { $value }
diag-fact-ports-filtered = Porty bez odpowiedzi tam, gdzie inne się otworzyły: { $value }
diag-fact-captive-portal =
    { $value ->
        [true] Sprawdzenie łączności dostało stronę logowania
       *[false] Sprawdzenie łączności dostało zwykłą odpowiedź
    }
diag-fact-load-idle-rtt = Czas odpowiedzi na wolnym łączu: { $value }
diag-fact-load-increase = Opóźnienie dodane pod obciążeniem: { $value }
diag-fact-load-down-increase = Opóźnienie dodane podczas pobierania: { $value }
diag-fact-load-up-increase = Opóźnienie dodane podczas wysyłania: { $value }
diag-fact-load-answered = Odpowiedzi na pomiar opóźnienia pod obciążeniem: { $value }
diag-fact-load-loss = Utracone pakiety pomiaru opóźnienia pod obciążeniem: { $value }
diag-fact-load-idle-loss = Utracone pakiety pomiaru opóźnienia na wolnym łączu: { $value }
diag-fact-load-down-rate = Prędkość pobierania: { $value }
diag-fact-load-up-rate = Prędkość wysyłania: { $value }
