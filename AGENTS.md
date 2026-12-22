# PFrame

@/home/pawel/dev/infra/docs/rules/php-critical.md

Jednoplikowy mikroframework PHP 8.4+ bez zależności runtime, kopiowany do konsumentów.

## Architektura i źródła prawdy

- `src/PFrame.php` to cały framework: klasy w namespace `PFrame`, globalne helpery w `namespace {}`. Konsument definiuje fasadę `class P1 extends \PFrame\Base`. Maile są poza zakresem (PHPMailer w projektach).
- `src/PFrameTesting.php` zależy od PHPUnit i nie jest w runtime autoloadzie; konsument kopiuje go osobno i wymaga w swoim `tests/bootstrap.php` po `vendor/autoload.php`.
- Publiczne API i zachowanie opisują `README.md` oraz `docs/testing-philosophy.md` (oba trafiają do paczki). Zmieniając zachowanie, popraw je w tym samym commicie; tutaj zostają tylko kontrakty i pułapki, których nie widać w sygnaturach.

## Wydajność

- `performance.trace=true` (`YYYYMMDD_perf.jsonl`) to standardowe źródło danych wydajności aplikacji; czyta je `/home/pawel/dev/infra/scripts/perf-report.py`.
- format v2 (tylko dodaje pola): top-level `v=2`, `request_id`, `pid`, `sapi`, `connection_aborted` (bool), `fatal` (`null` albo typ błędu fatalnego; `error` bez zmian); `performance.children_cpu_ms` (RUSAGE_CHILDREN); każde zdarzenie ma `id` i `parent` (id otaczającego spanu albo `null`), a spany dodatkowo `cpu_ms` i `mem_kb` (`memory_get_usage(false)`); najwyżej 5000 zdarzeń na request, nadmiar liczy `dropped_events` (chroni długie procesy CLI/cron, które zbierają zdarzenia bez zapisu)
- `requestId()` (`App`/`Performance`) przejmuje przychodzący `X-Request-ID` pasujący do `^[A-Za-z0-9._-]{8,64}$`, inaczej generuje 16 znaków hex; świeży po `resetRequestState()`/w każdym żądaniu workera. Odpowiedzi z `handle()` i strona fatala dostają nagłówek `X-Request-ID`, jeśli go nie ustawiono
- `measureHttp($service, $curlHandle)` zastępuje `curl_exec()` spanem `http.request` (`service`, `http_status`, `total_ms`, `dns_ms`, `connect_ms`, `tls_ms`, `ttfb_ms`, `bytes`, `curl_errno`); bez trace to czyste `curl_exec()`
- `measureProcess($program, $callback)` mierzy proces w spanie `process.exec` (`program`, `children_cpu_ms`, `exit_code` z wyniku `int` albo tablicy z intowym `exit_code`, inaczej `null`) i zwraca wynik callbacka bez zmian; callback musi poczekać na proces (`proc_close()`), aby jego CPU trafiło do RUSAGE_CHILDREN
- Na PHP ZTS `cpu_ms`, `wait_ms` i `children_cpu_ms` są `null`.
- Sesję otwieraj przez `$app->startSession()`, nie surowe `session_start()`, żeby zmierzyć oczekiwanie na blokadę.

## Dziennik zdarzeń (Events)

- Opcjonalny dziennik do odtwarzania sesji: `events.enabled=true` zapisuje `YYYYMMDD_events.jsonl` w `events.dir`. Ustawiaj `events.dir` jawnie; bez niego i bez `Log::init` zdarzenia nie są zapisywane (jedno ostrzeżenie w `error_log`). Proces bez `App` (CLI, worker) włącza warstwę przez `Events::configure([...])`.
- Klucze: `enabled`, `dir`, `retention_days` (90), `aggregate_routes` (wzorce tras → zbiorcza linia `http/poll` na minutę przez APCu; odpowiedzi 5xx zawsze osobno jako `http/request`), `ignore_tables` (`['sessions']`), `mask_params` (dodatkowe nazwy parametrów/query z wolnym tekstem).
- Koperta v1: `v`, `ts`, `source` (`web`, `cli:<skrypt>`, `cron:<zadanie>`, `worker:<rola>` albo własne), `request_id` (web) lub `run_id`, `actor` (`user:<id>`, `api:<źródło>`), `actor_start`, `sid` (skrót sesji), `sid_new`, `category`, `action`, `subject` (`<typ>:<id>`), `outcome` (`ok|rejected|failed|shown`), `duration_ms`, `ctx`.
- Automatycznie: `http/request` raz na żądanie po wysyłce, w shutdownie (po zamknięciu sesji) albo na końcu żądania workera, także przy 413, blokadzie sesji, `exit()` i fatalu (poza CLI również przed `run()`; `duration_ms` liczy się wtedy od awarii); zapisy SQL w `ctx.writes` (`insert|update|delete tabela`, wiersze, do 5 ID), bez wycofanych rollbackiem — także surowym `SAVEPOINT`/`ROLLBACK TO` przez `Db::exec` — osobno dla każdego połączenia `Db`; puste UPDATE/DELETE są pomijane, a bezpośrednie `$db->pdo()->exec()` niewidoczne; `ui/flash_added` i `ui/flash_rendered` z `PFrame\Flash` z typem, `text_id` (skrót treści) i długością, bez treści (`shown` = wyrenderowane, nie dowód wyświetlenia); `run/end` dla zadań `Tick`, a komendy Ticka dostają `PFRAME_RUN_ID`; odrzucenie `Middleware::csrf()` daje `auth/csrf_failed`. `Location` trafia jako wzorzec trasy (obce adresy jako sam host). Odpowiedź wysłana przed `run()` wymaga `$app->trackRequestEvent()` na początku front controllera.
- Konsument: `Events::startCli($argv[0])` w bootstrapie CLI (dziedziczy `run_id` z env `PFRAME_RUN_ID`, który rodzic ustawia dla procesów potomnych); `Events::startRun($source, $runId)` + `finishRun($ctx, $outcome, $onlyIfUsed)` + `resume($previous)` wokół iteracji własnych workerów; `Events::setActorResolver()` gdy aktor nie jest w `$_SESSION['user']['id']`; `Events::record($category, $action, $ctx, $subject, $outcome)`; `Events::maintain()` raz na noc (kompresja zamkniętych dni po weryfikacji archiwum, z dopisaniem do istniejącego `.gz` zamiast nadpisania; retencja tylko plików z prefiksem daty, usuwanie aktorów z `Events::queueForget('user:ID')`; nie rzuca wyjątków, błąd zwraca jako `failed=<klasa>`); zdarzenia klienta (beacony) wskazują stronę w `ctx.page_request_id`, a odtworzenie łączy je z żądaniem strony; testy resetują stan przez `Events::disable()`.
- Słownik: `auth/login|login_failed|logout|csrf_failed|impersonate`; `entity/created|updated|deleted` z `subject=<typ>:<id>` i nazwami pól w `ctx.field(s)`, bez wartości; kanał wyjściowy jako kategoria (`email`, `sms`, `telegram`, `voice`, `http`) z czasownikiem (`queued|sent|failed|retry|attempt`) i identyfikatorami w kluczach `*_id`; `log/warn|error` z miejscem wywołania, nie treścią. Nie zapisuj treści wiadomości, numerów telefonów, adresów, tokenów ani wartości pól.
- Lista dozwolonych danych: w `ctx` zostają liczby, wartości logiczne, identyfikatory (`id`/`*_id`), daty i ciągi bez spacji do 64 znaków; tekst ze spacjami staje się `[text:<długość>]`, z wyjątkiem kluczy `title`, `label`, `*_title` i `*_label` (stałe etykiety UI i nazwy usług). Wartości query i parametrów trasy muszą być pojedynczym słowem do 40 znaków; `mask_params: ['*']` maskuje wszystkie.
- Maskowanie: klucze `Events::sensitiveKey()` (słowa w snake/camelCase, np. `password`, `api_key`, `csrf_token`, dokładne `code`, `state`) → `[x]`; parametry i query z `FREE_TEXT_PARAMS` → `[x]` z wyjątkiem dat. `mask_params` maskuje też daty i dopasowuje nazwy bez rozróżniania wielkości liter ASCII. Numery 9–17 cyfr → `[num]`; teksty bez HTML, tokeny 16+ znaków z literą i cyfrą → `[tok]` (slugi z myślnikami zostają), e-mail → `[email]`, numery → `[num]`, do 200 znaków; klucze `id`/`*_id` zachowują identyfikatory; segment ścieżki 12+ znaków z cyfrą → `[x]`. Przychodzący `X-Request-ID` nie jest zaufany; odtwarzaj po aktorze i sesji.
- Analiza każdej aplikacji jednym skryptem: `bin/events stats DIR [--from --to --json]` i `bin/events replay DIR --actor=user:ID|--request=ID [--from --to]`.

## Bezpieczeństwo i pułapki

- Limit `max_request_body_bytes` nie zastępuje limitów serwera WWW ani `post_max_size` / `upload_max_filesize`.
- Po logowaniu `Session::regenerate()`; flash ustawiaj przed czyszczeniem sesji (`session_regenerate_id(true)`, nie `destroy()`). Logout = POST + CSRF.
- Unieważnienie sesji przez usunięcie jej wiersza w `sessions` jest trwałe także dla żądań w toku: `Session` nie odtwarza przy zapisie wiersza sesji odczytanej jako aktywna (wiersz istniał i nie był przeterminowany przy `read()`). Gwarancja dotyczy tego samego ID w tym samym cyklu odczyt–zapis: wiersz przeterminowany przy `read()` liczy się jako brak, a regeneracja zapisuje całe bieżące `$_SESSION` pod nowym ID. Konsument, który usuwa wiersz własnej bieżącej sesji i chce ją zachować, wyklucza bieżące ID z `DELETE` albo regeneruje ID sesji; gdy ma zostać sam flash (np. po „wyloguj wszędzie”), przed zapisem pod nowym ID usuwa z `$_SESSION` dane logowania.
- Zapis niezmienionych danych bez trafionego `read()` (nowe ID, wiersz przeterminowany przy odczycie, `updateTimestamp()` bez `read()`) sprawdza aktualność wiersza w samej instrukcji SQL: aktywny wiersz dostaje tylko nowy `stamp`, przeterminowany jest zastępowany w całości, a brakujący powstaje.
- `run()` i `sendAndExit()` zamykają sesję przed wysłaniem odpowiedzi, więc zapis do `$_SESSION` w callbacku `SseResponse` ani w shutdown handlerze nie jest utrwalany.
- Fatal i wyjątek przed `run()` obsługuje shutdown: najpierw log, zamknięcie sesji i zdarzenie, potem odpowiedź przez handler z `setErrorPageHandler()`, na końcu trace (po OOM może się nie zmieścić w pamięci), więc handler nie może wołać `exit` ani zakładać pełnego bootstrapu.
- `App` poza CLI wyłącza `display_errors` i włącza `log_errors`, także wbrew lokalnemu `php.ini`; w dev ustaw `debug` na 3 i czytaj log PHP. Błąd przed `new App()` nadal zależy od `php.ini` konsumenta, a bez tego pliku FrankenPHP pokazuje błędy i ich nie loguje.
- Osobny log ostrzeżeń (`warnings_log`, domyślnie włączony) to `YYYYMMDD_php_warnings.log` w katalogu z `Log::init()`: każde miejsce w kodzie raz na dobę, bo log nie ma retencji. Zapisane deprecacje nie trafiają już do natywnego logu PHP; zwykłe ostrzeżenia trafiają tam nadal, bo alarm Loki szuka `PHP Warning`. Nie zwracaj dla nich `true` z handlera.
- Handler ostrzeżeń poza `handle()` działa tylko poza CLI (PHPUnit oznacza pozostawiony handler jako ryzykowny). Własny `set_error_handler()` konsumenta przejmuje tam ostrzeżenia, a w middleware i kontrolerze nie jest wywoływany; nie przekazuj mu ich, bo PHP nie ujawnia maski, z którą go zarejestrowano.
- We wpisach 5xx i `Fatal error` klucz `message` musi być pierwszy, a tekst `ERROR Fatal error` bez zmian: czyta je `/home/pawel/dev/infra/scripts/watchdog-audit.sh`.
- `TickTask::command()` uruchamia przez shell (`;` i `&&` działają): tylko stałe komendy albo `escapeshellarg()`.
- CSP wymaga `style-src 'unsafe-inline'` (strony błędów, DebugBar); skryptów bez `unsafe-inline`.
- `trusted_proxies` przyjmuje dokładne IP lub nazwy hostów (np. `infra_caddy`), nie CIDR.
- `Cache::pruneExpired()` uruchamiaj okresowo (`Tick`/cron); nieodczytywane wygasłe pliki nie znikają same.
- W testach z zagnieżdżonymi transakcjami używaj `rollbackAll()`, nie pojedynczego `rollback()`.
- Gdy PHPStan nie rozpoznaje globalnego helpera, użyj punktowego `@phpstan-ignore-next-line` zamiast komplikować docblocki.
- Test fallbacku `error_log()` musi snapshotować i przywracać statyczny stan `Log`.
- Przy zmianie SQL zaktualizuj testy, które celowo asertują literalne zapytania.
- `example/` jest w `.gitignore`: zmienione demo waliduj osobno, nie pojawi się w `git status`.

## Testy i walidacja

- `bin/test full` przed oddaniem zmiany (składnia, Unit, Integration, Contracts, kopie konsumentów, PHPStan); CI uruchamia `bin/test ci` (plus pokrycie ≥ 85%). Pozostałe profile: `bin/test --help`.
- Reguły kodu (strict_types, `===`, 1TBS, konwencja helperów `*S()`, istnienie ścieżek i symboli w tym pliku, README i `docs/`) oraz zgodność sekcji „Dziennik zdarzeń” i formatu trace z kodem sprawdzają `tests/Contracts/CodeRulesTest.php` i `tests/Contracts/AgentsContractTest.php`.
- PHPUnit 13 nie obsługuje `-v`; użyj `--debug`.
- Zachowuj polskie komunikaty użytkowe.
- Port hosta `3306` należy do MySQL w GitHub Actions; nowy stały listener najpierw zarejestruj w `/home/pawel/dev/infra/local-ports.json`.

## Konsumenci

- Stan kopii (tylko odczyt): `./bin/check-consumers.sh /home/pawel/dev`.
- Wydanie: `./bin/release [--push] [konsument ...]` kopiuje pliki, zapisuje SHA w `lib/PFRAME_VERSION`, uruchamia bramkę konsumenta i commituje u niego; szczegóły w nagłówku skryptu. Deploy każdego konsumenta to jego własna procedura.
- Każdy konsument musi mieć `composer test` albo `composer test:pframe` (bramka `bin/release`).

## Wiedza i stan pracy

- Nowy plan w `docs/plans/` zaczyna się od `Status: draft|approved|active|done|superseded`; istniejących planów nie uznawaj za aktywne bez porównania z kodem. Backlog: jeden `tasks/TODO.md`.
