# Sentinel: reguły i skoroszyt (plan na 2026-10-22)

**Uwaga o kopiowaniu.** Zapytania poniżej mają proste cudzysłowy i ukośniki. Kopiuj je z tego pliku w zwykłym edytorze tekstu (Notatnik, VS Code), a nie przez edytor z autokorektą (Word, OneNote, notatki w przeglądarce), bo zamienia `"` na „typograficzne” i usuwa ukośniki, co psuje KQL.

## Ścieżki w portalu

- Azure: Microsoft Sentinel → `law-honeypot` → Konfiguracja → **Analiza**. Od 21.10 ta strona pokazuje komunikat o przeniesieniu do portalu Defender i link (zawiera identyfikator obszaru).
- **Reguły tworzy się więc w portalu Defender** (`security.microsoft.com`): Microsoft Sentinel → Konfiguracja → Analiza → Utwórz → Zaplanowana reguła zapytania. Pola kreatora są te same co w Azure, a nazwy mogą się nieco różnić.
- Skoroszyty: sprawdzić, czy są nadal w Azure (Zarządzanie zagrożeniami → Skoroszyty), czy też w Defenderze.
- Nie szukać po słowie „Analityka” w globalnej wyszukiwarce: prowadzi do produktu „Analitica” w Marketplace (zakup niemożliwy, nic nie kupować).
- Jeśli portal Defender poprosi o dołączenie obszaru roboczego (onboarding, przycisk typu „Połącz”), **nie klikać**, tylko zrobić zrzut ekranu i pokazać.

## Reguła 1: próba instalacji ładunku (łańcuch typu Mirai)

Zapytanie **przetestowane w Dziennikach 2026-10-21** (działa, zwraca adresy z obu wariantów).

Ustawienia: nazwa „Honeypot: próba instalacji ładunku (łańcuch typu Mirai)”, ważność Średnia, taktyki (propozycja) Wykonanie oraz Dowodzenie i kontrola, harmonogram co 1 godzinę z oknem 1 godziny, próg alertu więcej niż 0 wyników, mapowanie jednostki: Adres IP ← `SrcIp`, tworzenie incydentów włączone.

```
let okno = 1h;
Cowrie_CL
| where TimeGenerated > ago(okno) and EventId == "cowrie.command.input"
| extend sonda = Input in ("enable", "system", "shell", "sh", "linuxshell") or Input startswith "/bin/busybox ",
         instalacja = Input matches regex @"chmod \d+|echo -n\S*e? '\\x|>> \.\w|wget |tftp |curl "
| summarize ma_sonde = max(toint(sonda)), ma_instalacje = max(toint(instalacja)), polecen = count(), pierwsze = min(TimeGenerated), wariant = any(Variant) by SrcIp, Session
| where ma_sonde == 1 and ma_instalacje == 1
| summarize sesji = dcount(Session), polecen = sum(polecen), pierwsze = min(pierwsze), warianty = make_set(wariant) by SrcIp
```

## Reguła 2 (opcjonalna): brute-force

Co 10 minut, okno 10 minut, ważność Niska, mapowanie na IP.

```
Cowrie_CL
| where TimeGenerated > ago(10m) and EventId == "cowrie.login.failed"
| summarize prob = count(), nazwy = dcount(Username) by SrcIp, Variant
| where prob > 50
```

## Skoroszyt (pięć kafelków)

Kroki: Skoroszyty → Dodaj skoroszyt → Edytuj → Dodaj → Dodaj zapytanie, wklej zapytanie, Uruchom zapytanie, wybierz wizualizację, Gotowe edytowanie, Zapisz (nazwa, subskrypcja, grupa zasobów).

**Ruch w czasie** (wizualizacja: wykres czasu):

```
Cowrie_CL
| where TimeGenerated >= datetime(2026-10-20T18:43:00Z) and EventId == "cowrie.session.connect"
| summarize sesji = count() by bin(TimeGenerated, 1h), Variant
| order by TimeGenerated asc
```

**Etapy ataku** (wizualizacja: wykres słupkowy):

```
Cowrie_CL
| where TimeGenerated >= datetime(2026-10-20T18:43:00Z) and EventId == "cowrie.command.input"
| extend etap = case(Input matches regex @"chmod \d+|echo -n\S*e? '\\x|>> \.\w|wget |tftp |curl ", 3,
                     Input matches regex @"^(uname|cat /proc|cat /etc|ps|ls|id|whoami|free|df|mount|/bin/busybox cat)", 2,
                     Input in ("enable", "system", "shell", "sh", "linuxshell", "ping; sh") or Input startswith "/bin/busybox ", 1, 0)
| summarize maks_etap = max(etap) by Variant, SrcIp
| summarize etap1 = countif(maks_etap >= 1), etap2 = countif(maks_etap >= 2), etap3 = countif(maks_etap >= 3) by Variant
```

**Najczęstsze polecenia wg liczby różnych adresów** (tabela):

```
Cowrie_CL
| where TimeGenerated >= datetime(2026-10-20T18:43:00Z) and EventId == "cowrie.command.input"
| summarize adresow = dcount(SrcIp) by Input = substring(Input, 0, 60), Variant
| top 15 by adresow desc
```

**Podział protokołów** (wykres kołowy lub słupkowy):

```
Cowrie_CL
| where TimeGenerated >= datetime(2026-10-20T18:43:00Z) and EventId == "cowrie.session.connect"
| summarize sesji = count() by Protocol, Variant
```

**Udział warstw odpowiedzi** (tabela; wynik „model nie dostaje poleceń z ruchu”):

```
Cowrie_CL
| where TimeGenerated >= datetime(2026-10-20T18:43:00Z) and EventId == "cowrie.hybrid.llm_fallback"
| summarize zdarzen = count() by Layer, Reason, Variant
```

## Opcjonalne zapytanie: adresy powracające

Czy adresy znane sprzed startu okna trafiają tylko na stary adres (baseline)?

```
let wczesniej = Cowrie_CL | where TimeGenerated < datetime(2026-10-20T18:43:00Z) and EventId == "cowrie.session.connect" | distinct SrcIp;
Cowrie_CL
| where TimeGenerated >= datetime(2026-10-20T18:43:00Z) and EventId == "cowrie.session.connect"
| where SrcIp in (wczesniej)
| summarize sesji = count() by SrcIp, Variant
| order by sesji desc
```

## Zrzuty ekranu do pracy (rozdział o integracji z SIEM)

Każdy kafelek skoroszytu, ustawienia i wyniki reguły 1 (oraz 2), lista tabel w Dziennikach z `Cowrie_CL`, panel zbierania danych (reguła DCR), jeśli da się pokazać.
