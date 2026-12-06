# Hybrydowy honeypot IoT z modelem językowym i integracją z SIEM

Materiały do pracy inżynierskiej „Projekt i implementacja hybrydowego systemu honeypot dla środowisk IoT z wykorzystaniem dużych modeli językowych oraz integracją z systemem SIEM” (Natan Lazar, Politechnika Wrocławska).

Honeypot działa na Cowrie 3.1.2 i ma dwa warianty. Różnią się tylko tym, że wariant hybrydowy przekazuje część poleceń modelowi `ministral-8b-2512` przez pośrednika, a referencyjny nie.

## Zawartość

| Ścieżka | Zawartość |
|---|---|
| `patches/hybrid-vs-upstream.patch` | zmiany v1–v10.1 w Cowrie względem rewizji `df88a5b8718d30ad665e59e6ac9c4c919e6e9940` |
| `persona/` | system plików, procesy, tabela statyczna, podpowiedzi formatu i słownik logowania emulowanej kamery |
| `*.env` | konfiguracja wariantów |
| `proxy/`, `lab/` | pośrednik do API modelu i obraz kontenera agenta |
| `scripts/` | wdrożenie, laboratorium, test wierności, agent LLM i analizy ruchu |
| `scenarios/` | scenariusze sesji kontrolowanych |
| `docs/` | protokoły oceny i ich zamrożenia, plan badania z agentem, procedura zamiany adresów, zapytania KQL, dziennik zmian |
| `results/` | wyniki testu wierności, sesji agenta, sesji kontrolowanych i sond modelu |

## Odtworzenie

Pełna instrukcja jest w dodatku A pracy. Potrzebne są Linux albo WSL2, Docker, Git i Python 3. Badania kontrolowane można odtworzyć w całości, wdrożenia w chmurze nie, bo zasoby Azure usunięto.

1. Obraz honeypota, z katalogu, w którym leży klon tego repozytorium:
   ```bash
   git clone https://github.com/cowrie/cowrie && cd cowrie
   git checkout df88a5b8718d30ad665e59e6ac9c4c919e6e9940
   git apply ../hybrydowy-honeypot-iot/patches/hybrid-vs-upstream.patch
   cp ../hybrydowy-honeypot-iot/patches/_version.py src/cowrie/
   docker build -f docker/Dockerfile -t cowrie-local .
   ```
   Plik `_version.py` tworzy zwykle `pip install -e .`. Bez niego Cowrie w obrazie nie startuje i zgłasza `Unknown command: cowrie`.

2. Klucz API Mistral, w katalogu repozytorium:
   ```bash
   cp secrets.env.example secrets.env
   nano secrets.env
   ```
   W otwartym pliku po znaku `=` wklej klucz. Plik `secrets.env` jest w `.gitignore`.

3. Laboratorium:
   ```bash
   AGENT_MASK_MODE=surrogate ./scripts/lab-up.sh
   ./scripts/lab-check.sh
   ```
   Kontrola ma się skończyć napisem `SRODOWISKO W PORZADKU`. `AGENT_MASK_MODE=surrogate` włącza maskowanie zamiennikami, tak jak w badaniu. Z `LAB_FID=1` powstają też kontenery warunków testu wierności.

   | Kontener | Adres | Rola |
   |---|---|---|
   | `lab-baseline` | `172.31.0.21:2222` | wariant referencyjny |
   | `lab-hybrid` | `172.31.0.22:2222` | wariant hybrydowy |
   | `lab-fa` | `172.31.0.23:2222` | warunek A, tylko z `LAB_FID=1` |
   | `lab-fb` | `172.31.0.24:2222` | warunek B i zbiór M ze znacznikami |
   | `lab-fn` | `172.31.0.25:2222` | warunek N i zbiór M bez maskowania |
   | `lab-fs` | `172.31.0.26:2222` | zbiór M z zamiennikami |
   | `lab-fo` | `172.31.0.27:2222` | warunek O |

   Skrypty testów uruchamia się w kontenerze `lab-agent`, bo tylko on widzi honeypoty.

4. Kontrola kryteriów oceny, bez API:
   ```bash
   docker exec lab-agent python3 scripts/fidelity.py selftest
   docker exec lab-agent python3 scripts/fidelity_m.py selftest
   ```

5. Test wierności. Krótka próba na wariancie hybrydowym, około 2 minut:
   ```bash
   docker exec lab-agent python3 scripts/fidelity.py run --target 172.31.0.22:2222 --label test -n 2 --out results/test/hybryda.jsonl
   ```
   Pełny pomiar wymaga laboratorium uruchomionego z `LAB_FID=1`. Każdy warunek to 390 prób, około pół godziny, np. warunek B i zbiór M z zamiennikami:
   ```bash
   docker exec lab-agent python3 scripts/fidelity.py run --target 172.31.0.24:2222 --label B -n 30 --out results/nowe/B.jsonl
   docker exec lab-agent python3 scripts/fidelity_m.py run --target 172.31.0.26:2222 --label M-surrogate -n 30 --out results/nowe-m/M-surrogate.jsonl
   python3 scripts/analyze_fid.py results/nowe
   python3 scripts/analyze_m.py results/nowe-m
   ```
   Pozostałe warunki analogicznie, według tabeli adresów.

6. Agent LLM. Jedna sesja, do 6 minut:
   ```bash
   docker exec lab-agent python3 scripts/agent.py single --profile neutral --variant hybrid --hybrid 172.31.0.22:2222 --model ministral-14b-2512 --out results/test/agent
   ```
   Pełna seria, 120 sesji, kilka godzin. Ziarna 1 i 2 dają tę samą kolejność sesji co w badaniu:
   ```bash
   docker exec lab-agent python3 scripts/agent.py batch --profile neutral --blocks 30 --seed 1 --baseline 172.31.0.21:2222 --hybrid 172.31.0.22:2222 --model ministral-14b-2512 --out results/agent/nowe
   docker exec lab-agent python3 scripts/agent.py batch --profile suspicious --blocks 30 --seed 2 --baseline 172.31.0.21:2222 --hybrid 172.31.0.22:2222 --model ministral-14b-2512 --out results/agent/nowe
   python3 scripts/agent-join.py results/agent/nowe/sessions.csv
   python3 scripts/agent-analysis.py results/agent/nowe
   ```
   `agent-join.py` kopiuje logi z działających kontenerów, więc uruchamia się go przed usunięciem laboratorium.

7. Zestawienia z wyników zapisanych w repozytorium, bez API i bez laboratorium. Dają liczby podane w pracy:
   ```bash
   python3 scripts/analyze_fid.py results/fidelity
   python3 scripts/analyze_m.py results/fidelity-m
   python3 scripts/agent-analysis.py results/agent/final
   ```

8. Usunięcie laboratorium i klucza:
   ```bash
   ./scripts/lab-down.sh
   rm secrets.env
   ```

9. Ruch internetowy: `scripts/arm-up.sh` i `scripts/proxy-up.sh` na maszynie z dwoma adresami publicznymi, potem analizy na plikach `cowrie.json`. Adresy wpisuje się do `scripts/hosts.env`, a adresy własne do `scripts/own_ips.txt` (wzory z końcówką `.example`).

## Zamrożenia

Repozytorium jest kopią bez historii, więc stan zamrożonych plików sprawdza się skrótami SHA-256 z `docs/zamrozenie-*.txt`. Etykiety z repozytorium roboczego:

| Etykieta | Rewizja | Zakres |
|---|---|---|
| `protokol-v1` | `3c1fe36` | protokół oceny, zbiór T |
| `protokol-v1.1` | `987cfb0` | zbiór M i warunek O |
| `agent-v1` | `d9ba6a6` | kod i konfiguracja agenta |
| `agent-final-done` | `407461c` | wyniki serii końcowej agenta |
| `okres-2-start` | `fc7f287` | zamiana adresów, wersja v10.1 |

Pliki `scripts/agent.py`, `scripts/fidelity.py`, `scripts/fidelity_m.py`, `scripts/analyze_m.py` i łatka zostały w postaci użytej w badaniach. `scripts/fidelity.py` różni się od zamrożonego jedną linią tolerancji w teście Fishera, a kryteria są takie same.

## Czego nie ma

- surowych logów z ruchu internetowego, bo zawierają adresy źródłowe,
- adresów publicznych honeypotów, adresu administratora, kluczy API i identyfikatorów zasobów chmury,
- działającego wdrożenia, bo zasoby Azure usunięto 30.11.2026,
- roboczych notatek autora.
