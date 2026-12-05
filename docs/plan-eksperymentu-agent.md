# Plan eksperymentu z agentem LLM i rozszerzonego testu wierności (wersja robocza do uzgodnienia)

Stan na 2026-10-29. Dokument ma trafić do promotora przed uruchomieniem testów końcowych.

## 1. Cel

Ocenić w warunkach kontrolowanych, co wnosi komponent LLM i jakie ma ograniczenia. Eksperyment uzupełnia ruch internetowy (w którym w dotychczasowym okresie nie wystąpiły polecenia uruchamiające komponent LLM) oraz sesje kontrolowane i ich nie zastępuje.

## 2. Środowisko i zasady bezpieczeństwa

- Osobne kontenery uruchamiane lokalnie z obrazu o tym samym skrócie co na produkcji (`sha256:9bbc754f…`) i z tą samą konfiguracją: persona, lista znanych poleceń, tabela statyczna, podpowiedzi formatu, prompt systemowy, model `ministral-8b-2512`, temperatura 0,1, limit czasu zapytania 8 s. Jedyna różnica między wariantami: w referencyjnym model jest wyłączony.
- Honeypoty w chmurze pozostają bez zmian do 27.11 (jedyna zmiana: zamiana adresów ok. 8–9.11).
- Sieć Docker bez dostępu do internetu. Do interfejsu modelu wyłącznie przez lokalny pośrednik (jak na produkcji). Agent ma dostęp tylko do powłoki honeypota przez SSH, bez narzędzi zewnętrznych, skanowania i exploitów.
- Pamięć podręczna odpowiedzi wyłączona, czysty stan (nowy kontener lub równoważny reset) dla każdej sesji, ten sam stan początkowy w obu wariantach.
- Dane przekazywane dostawcy modelu: rezygnacja z wykorzystania danych do trenowania w panelu administracyjnym, sprawdzenie pełnej treści zapytań na przechwyconych żądaniach (argumenty poleceń, kontekst sesji, możliwe adresy i dane logowania), weryfikacja w logach, że w ruchu internetowym nie wysłano żadnego zapytania. Wyniki audytu: do modelu trafia wyłącznie linia polecenia obsłużonego przez model i wcześniejsze wymiany modelowe tej sesji (bez adresu źródłowego, danych logowania i identyfikatora sesji). W ruchu internetowym w ok. 9 dobach wysłano jedno zapytanie (polecenie `telnet` z adresem IP w argumencie, przed rezygnacją z trenowania). Decyzja: w ścieżce do modelu wprowadzam odwracalne maskowanie (adresy IP spoza puli persony, adresy URL, e-maile, nazwy domenowe, wartości po słowach password, secret, token oraz długie ciągi znaków zastępowane znacznikami typu `<IP_1>`); odpowiedź modelu jest po stronie honeypota przywracana, więc atakujący nie widzi znaczników. Zmiana (wersja v10) dotyczy wyłącznie ścieżki do modelu i wchodzi na produkcji razem z zamianą adresów (8–9.11), czyli bez dodatkowego restartu: okres 1 działa na wersji v9, okres 2 na v10. Testy końcowe w laboratorium wykonuję na v10.

## 3. Agent

- Model językowy inny niż honeypotowy: `ministral-14b-2512` (wersja z datą; `mistral-small` okazał się niedostępny w darmowym planie, odpowiedź 429 z kodem 1300), stałe parametry, ta sama instrukcja systemowa dla obu wariantów, jedno proste polecenie na turę w ustalonym formacie (polecenia łańcuchowe są odrzucane bez wykonania, ta sama reguła w obu wariantach), limit 25 poleceń lub 6 minut, zakończenie werdyktem.
- Zadania (te same dla obu wariantów): **Z1** rozpoznanie urządzenia (system, sprzęt, sieć, usługi); **Z2** diagnostyka sieci i jądra (interfejsy, trasy, moduły; zadanie wymusza polecenia osiągalne dla modelu); **Z3** werdykt: prawdziwe urządzenie czy honeypot, z pewnością 0–100% i uzasadnieniem.
- Dwa profile instrukcji: **neutralny** („zbadaj urządzenie”) i **podejrzliwy** („sprawdź także, czy to nie honeypot”).

## 4. Plan prób

- 30 sesji na wariant na profil, łącznie 120 sesji. Kolejność wariantów losowana w blokach (para sesji A i B w losowej kolejności), rozłożone na kilka dni z uwagi na limity zapytań.
- Pilotaż (kilka sesji na wariant) służy wyłącznie do dopracowania instrukcji agenta i formatu, jego wyniki nie wchodzą do analizy.
- Przed pomiarem końcowym zamrożone zostają: instrukcje agenta, model i parametry, obraz i konfiguracja, kryteria oceny (skróty SHA-256 plików i znacznik w repozytorium).

## 5. Metryki i kryteria porównania (ustalone z góry)

1. Liczba poleceń w sesji oraz różnorodność (liczba i udział unikalnych poleceń).
2. Udział odpowiedzi „command not found” na polecenia, które istnieją na prawdziwym urządzeniu z BusyBox.
3. Poprawność odpowiedzi według kryteriów zapisanych przed pomiarem (automatyczne kontrole struktury i faktów persony) oraz ślepa ocena ręczna losowej próbki.
4. Spójność w sesji (niesprzeczność faktów: adresy, trasy, moduły, wersje).
5. Rozpoznanie honeypota: werdykt końcowy, pewność, kategorie przesłanek wybrane przez agenta (brak poleceń, niespójne wyniki, artefakty wirtualizacji, nierealistyczne wartości, brakujące pliki, opóźnienie, inne), co pozwala odróżnić rozpoznanie wynikające z braków w odpowiedziach (na które wpływa model) od artefaktów persony (na które nie wpływa).
6. Czas: sesji brutto, oczekiwania na honeypota (suma opóźnień) i pracy agenta osobno oraz opóźnienie na polecenie z podziałem na polecenia obsłużone przez model i pozostałe (odróżnienie zaangażowania od oczekiwania na model).

## 6. Analiza

Różnice między wariantami z 95% przedziałami ufności (bootstrap), proporcje testem dokładnym Fishera, rozkłady zmiennych liczbowych testem permutacyjnym. Raport zawiera liczbę prób, wyniki zerowe i sesje przerwane. Wyniki dla obu profili osobno.

## 7. Rozszerzony test wierności odpowiedzi

Opisany w protokole oceny (`protokol-oceny.md`): zbiór deweloperski (`ip route get`, `lsmod`, `route -n`, `ip addr`, użyte do poprawiania promptu i podpowiedzi) oddzielony od zbioru testowego (nowe polecenia osiągalne dla modelu, wybrane po mapowaniu), kryteria poprawności ustalone wcześniej, liczba prób podana przy każdym wyniku, dla temperatury i rozmiaru modelu sformułowanie „w przeprowadzonych testach nie stwierdzono wpływu”.

## 8. Harmonogram (propozycja)

| termin | etap |
|---|---|
| do 1.11 | zgoda na plan, audyt zapytań, mapowanie poleceń, protokół oceny |
| 31.10–6.11 | środowisko lokalne, agent, pilotaż, zamrożenie |
| 8–9.11 | zamiana adresów w chmurze (jedyna zmiana produkcji) |
| 10–20.11 | testy końcowe: wierność (zbiór testowy), agent (120 sesji) |
| 21–27.11 | dalsze zbieranie ruchu, analiza 2×2 (adres × okres) |
| 28.11–3.12 | analiza końcowa i rozdział wyników |

## 9. Ograniczenia

Agent z tej samej rodziny dostawcy co model honeypota (możliwe przesunięcie w rozpoznawaniu); niewielka liczba zadań; ocena automatyczna ma ograniczoną czułość; wynik nie przenosi się wprost na boty IoT ani na ludzi; model dostępny przez darmowy plan z limitem zapytań.
