# Dziennik zmian konfiguracji (okno ruchu internetowego)

Okno: od 2026-10-20 18:43 UTC. Zamrożenie konfiguracji od 2026-10-26 (wytyczna promotora) do 2026-11-27, z jedyną zmianą: zamiana adresów obu wariantów ok. 8-9.11.
Zmiany z tabeli (20–23.10) dotyczyły wyłącznie ścieżki modelu (hybryda) albo restartu kontenerów; przez pierwsze 6 dób okna w ruchu internetowym nie wystąpiło żadne zdarzenie uruchamiające model (0), więc te zmiany nie wpływały na zachowanie honeypotów wobec tego ruchu. Później pojedyncze polecenia uruchamiały model (do 13.11 ok. 16:20 UTC: 71 wywołań od adresów obcych w wariancie hybrydowym, w tym 1 przed 29.10). Zamiana adresów z 9.11 (obraz v10.1, maskowanie zamiennikami) zmieniła ścieżkę modelu już w tym ruchu (okres 2).

| czas (UTC) | co | warianty | źródło czasu |
|---|---|---|---|
| 2026-10-20 18:43 | start okna: persona v2, poprawki v5-v7, model ministral-8b-2512, temperatura domyślna 0,7 | oba | notatki |
| 2026-10-21 ~15:24 | hybryda: temperatura 0,1, restart | hybryda | notatki, log kontenera |
| 2026-10-21 ~17:46 | hybryda: poprawka v8 (usuwanie echa) i podpowiedzi formatu (pierwsza wersja), restart | hybryda | commit 19:46 lokalnie, notatki |
| 2026-10-21 ~18:40 | hybryda: podpowiedzi formatu po poprawce (bez zdania o ip addr), restart | hybryda | notatki, stan kontenera 18:46 |
| 2026-10-23 17:04 | obraz z poprawką v9 (limit czasu zapytania do modelu 8 s), restart obu kontenerów | oba | docker inspect |

Obraz od 2026-10-23: sha256:9bbc754f7e9a9adad1235cff0175f2554561de588069557c123d86e056328522 (oba kontenery Cowrie). Pośrednik (nginx): bez zmian od 2026-10-20 18:33.
Zamiana adresów wykonana 2026-11-09: start kontenerów 20:57:20 UTC (baseline) i 20:57:21 UTC (hybryda); okres 2 liczony od 20:57 UTC.
- 2026-11-09 20:58 UTC: ZAMIANA ADRESOW: baseline z A na B, hybryda z B na A (okres 2). Obraz i konfiguracja: uzupelnic (docker inspect).
- 2026-11-09: ZAMIANA: uzupelnienie wpisu: obraz 1ee66558 (v10.1) w obu kontenerach, w hybrydzie MASK=yes, MASK_MODE=surrogate, HINTS=hints.json; start kontenerow 20:57:20 UTC (dokladnie wg StartedAt w ~/dane-honeypot/zamiana-start-utc.txt); zgoda promotora 9.11 (mail: realizowac zgodnie z planem); po zamianie odpowiedzi 429 od API dostawcy (kod 1300), niezwiazane z zamiana.
- 2026-11-09 ok. 22:15 UTC: limit API dostawcy dla ministral-8b-2512: 2 zapytania/min i 40000 tokenow/min (naglowki x-ratelimit); sondy dzienne i sesje agenta zablokowane do wyjasnienia; ruch produkcyjny bez wplywu (nieliczne polecenia uruchamiajace model).
- 2026-11-13 12:19 UTC: wlaczono plan API Pay-as-you-go (przedplata 10 EUR, bez automatycznego doladowania); limity (naglowki x-ratelimit): ministral-8b-2512 750 zapytan/min i 1000000 tokenow/min, ministral-14b-2512 120 zapytan/min i 1500000 tokenow/min (wczesniej ok. 2 zapytania/min i 40000 tokenow/min); powod: limit darmowego poziomu od 9.11; konfiguracja honeypota bez zmian.
- 2026-11-13: pierwszy przebieg sesji koncowych agenta (9.11 ok. 21:21 UTC do 10.11 08:48 UTC, 120 sesji, uruchomiony przy limicie API 2 zapytania/min): 112 z 120 sesji zakonczylo sie bledem (OSError), sesje trwaly do ok. 360 s; uznany za niewazny z powodow technicznych niezaleznych od wynikow; w tym oknie produkcja nie wyslala zadnych zapytan do modelu (liczniki posrednika i Sentinel: poza sondami autora brak zdarzen); dane zarchiwizowane w results/agent/final-przebieg1-niewazny-2026-11-13 i nie wchodza do analizy. Powtorka w calosci z tym samym protokolem i ziarnami (1 i 2) w czystym katalogu results/agent/final.
- 2026-11-13 12:30:51 UTC: start czystego przebiegu sesji koncowych agenta (laboratorium, ten sam klucz API co produkcja; model ministral-14b-2512, ziarna 1 i 2, 30 blokow na profil); koniec: do uzupelnienia.
- 2026-11-13: koniec czystego przebiegu sesji koncowych agenta 15:01 UTC (start 12:30:51 UTC); wyniki w results/agent/final; kopie logow laboratorium w ~/dane-honeypot/lab-agent-final-2026-11-13-1601; proxy laboratorium bez odpowiedzi 429.
- [BŁĘDNY WPIS, zob. korekta z 22.11.2026 na końcu pliku] 2026-10-22 10:05 UTC (obserwacja, nie zmiana konfiguracji): pierwsze zdarzenia w Sentinelu (powiazanie reguly zbierania z maszyna); zdarzenia z okna 2026-10-20 18:43 - 2026-10-22 10:05 sa tylko w plikach lokalnych (baseline 135571, hybryda 212368); od 2026-10-23 dobowe liczby zgodne z plikami lokalnymi; analizy ruchu z plikow lokalnych.
- 2026-11-21: narzedzia analizy (nie honeypoty): w fisher() (fidelity.py, analyze_m.py, sensitivity.py, agent-analysis.py) tolerancja p0+1e-12 zastapiona p0*(1+1e-7) (zawyzala p ponizej ok. 1e-9); kryteria poprawnosci bez zmian (git diff protokol-v1 -- scripts/fidelity.py: jedna linia); skrot SHA-256 fidelity.py rozni sie od zamrozonego.

## 22.11.2026: korekta wpisu o początku danych w Sentinelu
- Wcześniejszy wpis (początek danych 22.10.2026 10:05 UTC, brak ok. 39 h ruchu, 135 571 zdarzeń wariantu referencyjnego i 212 368 hybrydowego) był błędny.
- Przyczyna: retencja obszaru `law-honeypot` wynosiła 30 dni. Zapytanie `min(TimeGenerated)` dało różnicę dokładnie 30 dni, a najstarsze zdarzenie przesuwało się z upływem czasu.
- Tabela `Usage` pokazuje przesyłanie od 19.10.2026 19:00 UTC, więc dane dotarły w całości przed wygaśnięciem.
- Analizy ruchu oparte na lokalnych plikach cowrie.json (od 20.10.2026 18:43 UTC) są kompletne. Odczyty z Sentinela do 19.11 były kompletne, od 20.11 są niepełne.
- Retencję podniesiono do 90 dni 22.11.2026 o 15:27 UTC (potwierdzone odczytem az monitor log-analytics workspace show: retentionInDays = 90).
