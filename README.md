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

1. Obraz honeypota, z katalogu, w którym leży klon tego repozytorium:
   ```bash
   git clone https://github.com/cowrie/cowrie && cd cowrie
   git checkout df88a5b8718d30ad665e59e6ac9c4c919e6e9940
   git apply ../hybrydowy-honeypot-iot/patches/hybrid-vs-upstream.patch
   cp ../hybrydowy-honeypot-iot/patches/_version.py src/cowrie/
   docker build -f docker/Dockerfile -t cowrie-local .
   ```
   Plik `_version.py` tworzy zwykle `pip install -e .`. Bez niego Cowrie w obrazie nie startuje i zgłasza `Unknown command: cowrie`.
2. Klucz API: w katalogu repozytorium utwórz poleceniem `nano secrets.env` plik z linią `COWRIE_LLM_API_KEY=` i po znaku `=` wklej klucz. Wzór jest w `secrets.env.example`.
3. Laboratorium: `scripts/lab-up.sh`, potem `scripts/lab-check.sh`. Z `LAB_FID=1` powstają też kontenery warunków testu wierności.
4. Test wierności: `scripts/fidelity.py` (zbiór T) i `scripts/fidelity_m.py` (zbiór M), zestawienia przez `scripts/analyze_fid.py` i `scripts/analyze_m.py`.
5. Agent LLM: `scripts/agent.py batch`, potem `scripts/agent-join.py` i `scripts/agent-analysis.py`.
6. Ruch internetowy: `scripts/arm-up.sh` i `scripts/proxy-up.sh` na maszynie z dwoma adresami publicznymi, potem analizy na plikach `cowrie.json`. Adresy wpisuje się do `scripts/hosts.env`, a adresy własne do `scripts/own_ips.txt` (wzory z końcówką `.example`).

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
