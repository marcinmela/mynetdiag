settings-tab = Ustawienia
settings-description = Cele testów, budżet, przechowywanie danych, język, motyw, uprawnienia, prywatność i aktualizacje.

settings-appearance = Wygląd
settings-theme = Motyw
settings-theme-light = Jasny
settings-theme-dark = Ciemny
settings-theme-system = Systemowy

settings-language = Język
settings-language-help = Zmiana działa od razu. Brakujące teksty są wyświetlane po angielsku.
settings-language-system = Systemowy ({ $language })
settings-language-partial = { $language } (przetłumaczono { $completion })
settings-language-missing =
    { $count ->
        [one] { $count } tekst nie jest jeszcze przetłumaczony i jest wyświetlany po angielsku.
        [few] { $count } teksty nie są jeszcze przetłumaczone i są wyświetlane po angielsku.
       *[many] { $count } tekstów nie jest jeszcze przetłumaczonych i są wyświetlane po angielsku.
    }

settings-translations = Pakiety językowe
settings-translations-help = Folder z plikami .ftl (na przykład de/) umieszczony w tym folderze dodaje język albo nadpisuje teksty istniejącego. Nie trzeba ponownie instalować aplikacji.
settings-translations-folder = Folder
settings-translations-reload = Wczytaj tłumaczenia ponownie
settings-translations-unavailable = Pakiety językowe działają tylko w aplikacji desktopowej.
settings-translations-issues =
    { $count ->
        [one] { $count } problem w pakietach językowych:
        [few] { $count } problemy w pakietach językowych:
       *[many] { $count } problemów w pakietach językowych:
    }
settings-translations-issue-folder-name = Nazwa folderu nie jest kodem języka (przykłady: de, pt-BR); folder jest pomijany.
settings-translations-issue-manifest = Nie da się odczytać pliku language.toml; pakiet działa bez niego.
settings-translations-issue-unreadable = Nie da się odczytać pliku; jest pomijany.
settings-translations-issue-empty = Folder nie zawiera plików .ftl i jest pomijany.

## Stan uprawnień (DESIGN §6, ADR 015)

settings-permissions = Stan uprawnień
settings-permissions-help = Na co system operacyjny pozwala aplikacji { -app-name }. Test zatrzymany przez brak uprawnienia jest oznaczony jako zablokowany, a nie jako usterka sieci.
settings-permissions-local-network = Dostęp do sieci lokalnej
settings-permissions-location = Lokalizacja (nazwa sieci Wi-Fi)
settings-permissions-icmp = Ping bez uprawnień administratora
settings-permissions-not-checked = Jeszcze nie sprawdzono. Sprawdzenie wysyła kilka pakietów do sieci lokalnej.
# $time – data i godzina sprawdzenia
settings-permissions-checked = Sprawdzono { $time }
# $time – data i godzina skanu
settings-permissions-checked-scan = Sprawdzono podczas skanu z { $time }
settings-permissions-check = Sprawdź teraz
settings-permissions-refresh = Odśwież

## Test prędkości (S22, ADR 027)

settings-speed = Test prędkości
settings-speed-help = Dokąd test prędkości wysyła dane, ile może ich zużyć i jakie zgody wyrażono. Monitory i testy ręczne mają wspólny limit dzienny.
settings-speed-server = Serwer
settings-speed-server-mlab = M-Lab
settings-speed-server-cloudflare = Cloudflare
settings-speed-server-ndt7 = Własny serwer ndt7
settings-speed-server-http = Własny serwer HTTP
settings-speed-server-mlab-help = Najbliższy serwer Measurement Lab, wybierany automatycznie. M-Lab publikuje każdy test razem z Twoim publicznym adresem IP.
settings-speed-server-cloudflare-help = Publiczne adresy testu prędkości Cloudflare (speed.cloudflare.com), przez HTTPS. Cloudflare widzi Twój adres IP jak każda strona; Lagtrail nie wysyła mu wyników, więc nic nie jest publikowane.
settings-speed-ndt7-url = Adres serwera ndt7
settings-speed-ndt7-url-help = Adres bazowy Twojego ndt-server, zaczynający się od wss:// lub ws://.
settings-speed-download-url = Adres URL pobierania
settings-speed-download-url-help = Duży plik lub adres, który przesyła dane strumieniem; gdy się skończy, jest pobierany ponownie.
settings-speed-upload-url = Adres URL wysyłania
settings-speed-upload-url-help = Przyjmuje żądania POST z treścią i odpowiada po jej odczytaniu. Bez niego mierzone jest tylko pobieranie.
settings-speed-streams = Równoległe połączenia
settings-speed-per-test = Dane na test
settings-speed-daily = Dane na dzień
settings-speed-latency-target = Opóźnienie mierzone do
# $used – MB zużyte dziś; $daily – MB na dzień
settings-speed-used-today = Zużyte dziś: { $used } z { $daily } MB.
settings-speed-save = Zapisz
settings-speed-saved = Zapisano.
settings-speed-consents = Zgody
settings-speed-consent-mlab = Testy na M-Lab (wyniki publikowane)
settings-speed-consent-cloudflare = Testy na Cloudflare
settings-speed-consent-own = Testy na własnym serwerze
# $time – kiedy wyrażono zgodę
settings-speed-consent-given = Wyrażona { $time }
settings-speed-consent-none = Brak zgody
settings-speed-consent-withdraw = Wycofaj

## Updates (S25, ADR 028)

settings-updates = Aktualizacje
settings-updates-help = Lagtrail szuka nowej wersji tylko po naciśnięciu „Sprawdź teraz” albo raz dziennie, jeśli włączysz automatyczne sprawdzanie. Sprawdzenie pobiera mały plik z GitHuba, który widzi Twój adres IP, jak przy każdym pobieraniu. Nie wysyła żadnego identyfikatora, informacji o Twojej sieci ani danych o użyciu. Każda aktualizacja jest weryfikowana kluczem podpisującym projektu przed instalacją.
# $version – the version of this copy, e.g. 1.0.0
settings-updates-current = Zainstalowana wersja: { $version }
settings-updates-unavailable = Aktualizacje są dostępne tylko w aplikacji desktopowej.
settings-updates-not-configured-title = Ta kopia nie aktualizuje się sama
settings-updates-not-configured = Została zbudowana bez klucza podpisującego aktualizacje (np. ze źródeł), więc nigdy nie łączy się z serwerem aktualizacji. Nowe wersje są na stronie wydań.
settings-updates-open-releases = Otwórz stronę wydań
settings-updates-channel = Kanał
settings-updates-channel-stable = Stabilny
settings-updates-channel-beta = Beta
settings-updates-channel-help = Beta dostaje nowe wersje wcześniej i może mieć więcej błędów. Po powrocie na kanał stabilny zostajesz przy wersji beta, dopóki nie wyjdzie nowsza wersja stabilna.
settings-updates-auto = Sprawdzaj automatycznie raz dziennie
settings-updates-auto-help = Domyślnie wyłączone. Gdy pojawi się aktualizacja, dostaniesz powiadomienie; nic nie zostanie zainstalowane bez Ciebie.
settings-updates-check = Sprawdź teraz
# $time – date and time of the last check
settings-updates-last-check = Ostatnio sprawdzono { $time }
settings-updates-last-failed = Ostatnie sprawdzenie nie powiodło się.
settings-updates-up-to-date = Masz najnowszą wersję.
# $version – the new version, e.g. 1.1.0
settings-updates-available = Dostępna jest wersja { $version }
settings-updates-install-help = Lagtrail pobierze ją, sprawdzi jej podpis i zainstaluje. Monitory wstrzymają się na czas ponownego uruchomienia.
settings-updates-install = Pobierz i zainstaluj
settings-updates-package-manager = Ta kopia została zainstalowana z pakietu .deb lub .rpm: zainstaluj aktualizację menedżerem pakietów albo pobierz ją ze strony wydań.
settings-updates-dev-build = Ta kopia nie jest zainstalowaną aplikacją (np. wersja deweloperska), więc nie może sama instalować aktualizacji.
# $version – the version that was installed
settings-updates-installed = Wersja { $version } jest zainstalowana
settings-updates-restart-help = Uruchom Lagtrail ponownie, aby dokończyć aktualizację.
settings-updates-restart = Uruchom ponownie
# System notification when the automatic check finds an update. $version – the new version
settings-updates-notification-title = Dostępny jest Lagtrail { $version }
settings-updates-notification-body = Otwórz Ustawienia → Aktualizacje, aby go zainstalować.
