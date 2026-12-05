# Procedura zamiany adresów i wdrożenia v10.x (9.11)

Cel: jedna zmiana produkcji w oknie zbierania (promotor: bez innych zmian do 27.11). Wszystko poniżej [WSL] w `~/projekty/honeypot-iot`, chyba że napisano inaczej. Czas: ok. 30 minut.

## A. Przygotowanie (można zrobić wcześniej, nic z tego nie zmienia działających honeypotów)

1. Wybór wersji maskowania wg reguły z `protokol-oceny-v1.1.md` (wynik na zbiorze M). W `llm.env` lokalnie: `COWRIE_HYBRID_MASK=yes` i `COWRIE_HYBRID_MASK_MODE=surrogate` albo `token` (zależnie od wyniku). Zatwierdzić w Gicie.
2. Kopia zapasowa poprzedniego obrazu na maszynie (do wycofania) i wgranie nowego obrazu. Kontenery nadal używają starego obrazu, więc nic się nie zmienia:
   ```
   ssh honeypot 'docker tag cowrie-local cowrie-local:v9'
   docker save cowrie-local | gzip | ssh honeypot 'gunzip | sudo docker load'
   ssh honeypot 'docker images cowrie-local --format "{{.Repository}}:{{.Tag}} {{.ID}}"; df -h / | tail -1'
   ```
   Oczekiwane: dwa wpisy (`cowrie-local:latest` z nowym ID i `cowrie-local:v9` ze starym).
3. Sprawdzenie, co zmieni synchronizacja repozytorium (tylko podgląd):
   ```
   rsync -avn --delete --exclude secrets.env --exclude docs --exclude .git --exclude cowrie.json --exclude results --exclude __pycache__ --exclude lab --exclude scripts/hosts.env --exclude scripts/own_ips.txt ./ honeypot:~/honeypot-iot/ | head -50
   ```
   Mają się różnić tylko: `llm.env`, skrypty, `persona/hints-T.json`. **Jeśli na liście są pliki w `persona/honeyfs` lub `persona/etc`, przerwij** (zmieniłyby zachowanie działającego honeypota).
4. Aktualny stan: `./scripts/daily.sh` (kopia danych i podsumowanie okresu 1) oraz `./scripts/backup-ssd.sh /mnt/e/INZYNIERKA_KOPIA`.
5. Próba na sucho: `./scripts/swap.sh` (ma pokazać: teraz baseline na A, hybryda na B; po zamianie odwrotnie).

## B. Zamiana (9.11)

1. `./scripts/daily.sh 2>&1 | tee ~/dane-honeypot/daily-$(date +%F)-przed-zamiana.log`
2. Synchronizacja (po sprawdzeniu z A3):
   ```
   rsync -av --delete --exclude secrets.env --exclude docs --exclude .git --exclude cowrie.json --exclude results --exclude __pycache__ --exclude lab --exclude scripts/hosts.env --exclude scripts/own_ips.txt ./ honeypot:~/honeypot-iot/
   ```
3. Zamiana: `./scripts/swap.sh --go` (usuwa oba kontenery, wolumeny z logami zostają, uruchamia je przez `arm-up.sh` na zamienionych adresach wewnętrznych, sprawdza stan, aktualizuje `hosts.env` i dziennik).
4. Kontrole po zamianie (wszystkie muszą wyjść poprawnie):
   ```
   ssh honeypot 'docker ps --format "table {{.Names}}\t{{.Status}}"; docker port cowrie-baseline | head -1; docker port cowrie-hybrid | head -1'
   ssh honeypot 'docker inspect -f "{{.Name}} {{.Image}}" cowrie-baseline cowrie-hybrid; docker inspect -f "{{range .Config.Env}}{{println .}}{{end}}" cowrie-hybrid | grep -E "^COWRIE_HYBRID_(MASK|MASK_MODE|HINTS)="'
   python3 scripts/probe-model.py -n 6 --label po-zamianie
   ```
   Oczekiwane: baseline związany z 10.0.0.5, hybryda z 10.0.0.4; **oba kontenery na tym samym obrazie**; w hybrydzie `COWRIE_HYBRID_MASK=yes` i właściwy tryb; sonda 6/6 (po patchu adresów sprawdza hybrydę pod nowym adresem).
5. Sentinel, po 10–15 minutach (Dzienniki): `Cowrie_CL | where TimeGenerated > ago(30m) | summarize count() by Variant` powinno pokazać oba warianty.
6. Zapis: uzupełnić wpis w `docs/dziennik-zmian.md` (czas UTC, skrót obrazu, konfiguracja), `git tag okres-2-start`, notatka w `docs/stan-prac.md`.

## C. Wycofanie (jeśli kontenery nie startują lub kontrole zawodzą)

```
ssh honeypot 'docker rm -f cowrie-baseline cowrie-hybrid; docker tag cowrie-local:v9 cowrie-local; cd ~/honeypot-iot && ./scripts/arm-up.sh baseline 10.0.0.4 && ./scripts/arm-up.sh hybrid 10.0.0.5'
sed -i 's/^BASELINE_ON=.*/BASELINE_ON=A/; s/^HYBRID_ON=.*/HYBRID_ON=B/' scripts/hosts.env
```
(`llm.env` z nowymi zmiennymi nie szkodzi staremu kodowi: nieznane zmienne są ignorowane.) Wpisać do dziennika, że zamiana nie doszła do skutku, i napisać do mnie.

## D. Po zamianie

- Okres 1: 20.10 18:43 UTC do czasu zamiany; okres 2: od zamiany do 27.11. Wyniki zestawiamy osobno dla obu adresów i obu okresów (układ 2×2).
- **Nie zmieniamy już niczego w konfiguracji** (poza codzienną rutyną). Dysk: `daily.sh` sprząta kopie tymczasowe; sprawdzaj `df` w sekcji „zasoby”.
- 27.11: koniec zbierania, kopia końcowa (`daily.sh`, `backup-ssd.sh`), wpis do dziennika.
