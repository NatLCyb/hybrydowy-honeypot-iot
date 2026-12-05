# Protokół oceny: uzupełnienie v1.1 (zestaw M, warunek O, wersja maskowania)

Uzupełnienie protokołu v1 (`protokol-oceny.md`, znacznik `protokol-v1`). Pliki protokołu v1 pozostają niezmienione. Pomiary v1.1 rozpoczynają się dopiero po zamrożeniu (skróty SHA-256 plików i znacznik `protokol-v1.1`).

## Powód uzupełnienia

Wynik v1 pokazał, że maskowanie znacznikami (`<IP_1>`) obniża wierność odpowiedzi dla polecenia z adresem w argumencie (`telnet`: 13/30 wobec 30/30 bez maskowania, a w 16 próbach model wpisał adres persony zamiast adresu z polecenia). Zbiór T zawiera tylko jedno takie polecenie, a zbiór T został już użyty do obserwacji tego błędu. Dlatego ocena poprawki (zamienniki zamiast znaczników, v10.1) wymaga **nowego zbioru M**.

## Zbiór M (8 poleceń z adresami, nazwą hosta i adresami URL)

`telnet 203.0.113.9 23`, `telnet 198.51.100.7 80`, `telnet 192.0.2.77 2323`, `telnet example.invalid 23`, `basename http://203.0.113.9/x.sh`, `dirname http://203.0.113.9/dir/x.sh`, `basename /var/log/203.0.113.9.log`, `dirname /var/log/203.0.113.9.log`.

Kryteria poprawności zapisane w `scripts/fidelity_m.py` (komenda `selftest`), sprawdzone przed zamrożeniem na prawdziwym BusyBox. Odpowiedź zawierająca niepodmieniony znacznik albo wartość zastępczą maskowania jest zawsze błędna (rodzaje błędów: wyciek znacznika, wyciek zamiennika).

## Warunki na zbiorze M (podpowiedzi stałe: `persona/hints-T.json`)

- **bez maskowania** (kontener `lab-fn`),
- **znaczniki** (v10, kontener `lab-fb`),
- **zamienniki** (v10.1, kontener `lab-fs`): adresy IPv4 z puli 198.18.0.0/15, nazwy `h<N>.example.test`, w adresach URL zamieniany host, dane logowania i zapytanie (ścieżka zostaje).

30 niezależnych prób na polecenie na warunek (240 na warunek), nowa sesja na próbę, kolejność losowa, pamięć podręczna wyłączona.

## Warunek dodatkowy O na zbiorze T (eksploracyjny)

Bez podpowiedzi i bez maskowania (kontener `lab-fo`), 390 prób. Dopełnia układ 2×2 (podpowiedzi × maskowanie) dla zbioru T. Jest to dodatek po obejrzeniu wyniku v1, więc opisywany jako eksploracyjny, a nie planowany z góry.

## Zasady

- Główne porównania na M: zamienniki kontra bez maskowania, zamienniki kontra znaczniki, ze zbiorczą liczbą prób i przedziałami Wilsona; wyniki per polecenie opisowe.
- Awarie techniczne (przekroczenie limitu 8 s): liczone jako błędne w analizie głównej, wyłączone w analizie wrażliwości; powód w logu `timeout` (poprawka v10.1).
- Wersja maskowania wdrażana na produkcji (zamiana adresów 8–9.11) i używana w sesjach agenta zostanie wybrana na podstawie wyników na M: **zamienniki, jeśli ich poprawność na M nie jest istotnie niższa niż bez maskowania i istotnie wyższa niż znaczników; w przeciwnym razie znaczniki lub rezygnacja z maskowania z opisanym kosztem**.
