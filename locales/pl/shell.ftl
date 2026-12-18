# Powłoka aplikacji: panel boczny, wspólne teksty.

-app-name = Lagtrail

shell-app-name = { -app-name }
shell-navigation = Nawigacja główna
shell-empty-tab = Ta zakładka jest na razie pusta. Jej zawartość pojawi się w kolejnej wersji.

## Ikona w zasobniku systemowym (ADR 015)

shell-tray-open = Otwórz { -app-name }
shell-tray-scan = Uruchom szybki skan
shell-tray-quit = Zakończ { -app-name }
shell-tray-tooltip = { -app-name }
shell-tray-tooltip-scanning = { -app-name }: trwa skan

## Postęp skanu, widoczny w panelu bocznym i w zakładce Diagnostyka

shell-scan-running = Trwa skan
shell-scan-phase-starting = Uruchamianie…
shell-scan-phase-fingerprint = Odczyt odcisku sieci
# $stage – numer trwającego etapu, od 1; $stages – liczba etapów
shell-scan-phase-stage = Etap { $stage } z { $stages }
shell-scan-phase-final-check = Sprawdzanie, czy sieć się nie zmieniła

## Problemy z zapisem (komunikat nad każdą zakładką)

shell-storage-newer-schema = Wyniki nie są zapisywane
    .body = Bazę danych utworzyła nowsza wersja aplikacji { -app-name }. Zaktualizuj aplikację. Do tego czasu wyniki są przechowywane tylko do zamknięcia aplikacji { -app-name }.
shell-storage-open-failed = Wyniki nie są zapisywane
    .body = Nie udało się otworzyć bazy danych. Wyniki są przechowywane tylko do zamknięcia aplikacji { -app-name }.

## Błędy poleceń

shell-error-scan-already-running = Skan już trwa.
shell-error-storage-failed = Nie udało się odczytać ani zapisać bazy danych.
shell-error-engine-stopped = Silnik pomiarów się zatrzymał. Uruchom ponownie { -app-name }.
shell-error-not-supported = Ta funkcja nie jest dostępna w tym systemie.
shell-error-open-failed = Nie udało się otworzyć ustawień systemowych.
shell-error-check-failed = Nie udało się przeprowadzić sprawdzenia.
shell-error-monitor-invalid = Ustawienia monitora są nieprawidłowe.
shell-error-monitor-over-budget = Monitory wysyłałyby więcej niż 20 pakietów na sekundę. Wydłuż odstęp albo wyłącz któryś monitor.
shell-error-monitor-not-found = Ten monitor już nie istnieje.
shell-error-alert-invalid = Reguła alertu jest nieprawidłowa.
shell-error-alert-not-found = Ta reguła alertu już nie istnieje.
shell-error-annotation-invalid = Notatka musi mieć tekst o długości najwyżej 500 znaków, a jej koniec nie może być przed początkiem.
shell-error-annotation-not-found = Ta notatka już nie istnieje.
shell-error-export-failed = Nie udało się zapisać pliku.
shell-error-wifi-scan-failed = Skanowanie Wi-Fi nie powiodło się. Spróbuj ponownie za chwilę.
shell-error-speed-consent-required = Test prędkości wymaga najpierw Twojej zgody.
shell-error-speed-metered = Połączenie jest taryfowe: test prędkości jest wyłączony, chyba że zezwolisz na ten jeden test.
shell-error-speed-data-limit = Dzisiejszy limit danych na testy prędkości został wykorzystany.
shell-error-speed-mlab-limit = Dzisiejsze testy M-Lab zostały wykorzystane (4 przez monitory, 40 łącznie). Spróbuj jutro albo użyj własnego serwera.
shell-error-settings-invalid = Ustawienie jest poza dozwolonym zakresem.
shell-error-update-not-configured = Ta wersja nie może sprawdzać aktualizacji.
shell-error-update-check-failed = Sprawdzenie aktualizacji nie powiodło się. Sprawdź połączenie i spróbuj ponownie.
shell-error-update-none-pending = Żadna aktualizacja nie czeka na instalację. Najpierw sprawdź aktualizacje.
shell-error-update-install-failed = Nie udało się pobrać lub zweryfikować aktualizacji, więc nic nie zostało zainstalowane.
shell-error-unknown = Coś poszło nie tak.

## Eksport i zrzuty ekranu (S17, ADR 022)

shell-export-menu = Eksportuj
shell-export-png = Obraz (PNG, 2×)
shell-export-svg = Obraz wektorowy (SVG)
shell-export-copy = Kopiuj obraz
shell-export-csv = Dane (CSV do arkusza)
shell-export-ndjson = Dane (NDJSON)
shell-export-json = Dane (JSON)
shell-export-saved = Zapisano { $file }.
shell-export-saved-records =
    { $count ->
        [one] Zapisano { $file } (jeden wiersz).
        [few] Zapisano { $file } ({ $count } wiersze).
       *[other] Zapisano { $file } ({ $count } wierszy).
    }
shell-export-copied = Skopiowano do schowka.
shell-capture = Zrzut ekranu tej karty
shell-capture-title = Zrzut ekranu karty
shell-capture-hide = Ukryj adresy IP i MAC
shell-capture-hide-hint = Adresy zostaną na obrazie zastąpione kropkami: rozmycie da się czasem odwrócić, zastąpienia nie.
shell-capture-save = Zapisz jako PNG
shell-capture-copy = Kopiuj
shell-capture-copied = Skopiowano zrzut ekranu ({ $width } × { $height }).
shell-capture-watermark = { -app-name } · { $date }
shell-capture-network = Sieć: { $network }

# Nagłówki kolumn w eksporcie CSV.
shell-export-column-time = Czas
shell-export-column-unix-ms = Czas uniksowy (ms)
shell-export-column-monitor = Monitor
shell-export-column-monitor-id = ID monitora
shell-export-column-seq = Próba w cyklu
shell-export-column-value-ms = Wartość (ms)
shell-export-column-status = Stan
shell-export-column-late-ms = Opóźnienie taktu (ms)
shell-export-column-network-id = ID sieci
shell-export-column-meta = Szczegóły (JSON)
shell-export-column-bucket = Przedział
shell-export-column-probes = Próby
shell-export-column-timeouts = Przekroczenia czasu
shell-export-column-errors = Błędy
shell-export-column-p10-ms = p10 (ms)
shell-export-column-p50-ms = Mediana (ms)
shell-export-column-p90-ms = p90 (ms)
shell-export-column-max-ms = Maksimum (ms)
shell-export-column-run-id = ID przebiegu
shell-export-column-suite = Zestaw
shell-export-column-state = Stan przebiegu
shell-export-column-duration-ms = Czas trwania (ms)
shell-export-column-label = Etykieta
shell-export-column-main-finding = Główny wniosek
shell-export-column-evidence-level = Poziom pewności
shell-export-column-end-time = Koniec
shell-export-column-end-unix-ms = Koniec, czas uniksowy (ms)
shell-export-column-kind = Rodzaj
shell-export-column-description = Opis
