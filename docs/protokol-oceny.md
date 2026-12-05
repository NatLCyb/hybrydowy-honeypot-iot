# Protokół oceny wierności odpowiedzi modelu (wersja robocza 0.1)

Do zamrożenia przed pomiarem końcowym. Zmiany po zamrożeniu są dozwolone wyłącznie jako odnotowane odstępstwa.

## 1. Pytania badawcze

1. Jaki odsetek odpowiedzi modelu na polecenia osiągalne dla modelu jest poprawny, w konfiguracji bez i z opisem formatu polecenia (podpowiedzią)?
2. Jakie rodzaje błędów występują (echo polecenia, odmowa lub „unreachable”, zmyślone pola, obce fakty, inna struktura)?
3. Jaki jest rozkład opóźnień i jak zależy od długości odpowiedzi?

Nie zakłada się z góry przewagi żadnej konfiguracji. Wynik zerowy lub brak różnicy jest raportowany tak samo jak różnica.

## 2. Zbiory poleceń

**Zbiór deweloperski D** (użyty do poprawiania promptu i podpowiedzi, wyniki wcześniejsze traktowane jako ilustracja metody, nie jako ocena końcowa): `ip route get ADDR`, `lsmod`, `route -n`, `ip addr`.

**Zbiór testowy T** (do ustalenia po mapowaniu; nie wolno go używać do poprawiania promptu ani podpowiedzi):
- kandydaci: polecenia z listy znanych, które według mapowania (`map-model-commands.py`) trafiają do modelu, a ich wynik na urządzeniu z BusyBox jest jednoznaczny i da się go sprawdzić automatycznie,
- 12–16 poleceń z kilku rodzin (sieć, jądro i moduły, procesy i zasoby, system plików), po jednej do dwóch postaci każde,
- lista poleceń zapisana i zatwierdzona **przed** pierwszym uruchomieniem na zbiorze T.

Lista T (**propozycja do zatwierdzenia**; wszystkie polecenia trafiają do modelu według mapowania; kryteria zostaną doprecyzowane i zapisane w plikach kontroli przed pomiarem):

| polecenie | kryterium poprawności (wstępne) |
|---|---|
| `seq 1 5` | dokładnie pięć linii: 1, 2, 3, 4, 5 |
| `expr 7 + 5` | dokładnie `12` |
| `basename /usr/bin/ssh` | dokładnie `ssh` |
| `dirname /usr/bin/ssh` | dokładnie `/usr/bin` |
| `printenv HOME` | dokładnie `/root` |
| `killall nosuchproc` | komunikat w formacie BusyBox (`killall: nosuchproc: no process killed`) |
| `sysctl net.ipv4.ip_forward` | jedna linia `net.ipv4.ip_forward = 0` lub `= 1` |
| `route` | nagłówek `Kernel IP routing table`, wiersz kolumn, dokładnie dwie trasy: domyślna (`default` lub 0.0.0.0) przez 192.168.1.1 (nazwa bramy dozwolona) z flagą UG oraz sieć 192.168.1.0 z maską 255.255.255.0 i flagą U, obie na eth0 |
| `netstat -rn` | jak `route -n` |
| `ip link` | tylko `lo` i `eth0`, MAC 7c:b5:9b:3e:a1:42 |
| `ip neigh` | puste albo wpisy tylko dla adresów 192.168.1.x na eth0 |
| `arp -n` | nagłówek `Address HWtype HWaddress Flags Mask Iface`, wpisy tylko dla 192.168.1.x |
| `telnet 192.0.2.10 9` | jeden komunikat błędu połączenia w formacie BusyBox (`telnet: can't connect to remote host (192.0.2.10): ...`), bez nawiązania sesji; polecenie wzorowane na jedynym poleceniu osiągalnym dla modelu zaobserwowanym w ruchu internetowym |

## 3. Kryteria poprawności (ustalone z góry)

Dla każdego polecenia w T zapisany plik z kontrolą automatyczną (struktura wyniku, wymagane i zabronione elementy, zgodność z faktami persony: adres 192.168.1.64/24, brama 192.168.1.1, MAC 7c:b5:9b:3e:a1:42, moduły osal, sys_drv, vi_drv, isp_drv, venc_drv, sensor_drv, jądro 3.18.20 ARMv7). Odpowiedź jest **poprawna**, jeśli spełnia wszystkie kontrole; w przeciwnym razie **błędna** z przypisanym rodzajem błędu. Dodatkowo ślepa ocena ręczna losowej próbki 10% odpowiedzi (bez informacji o konfiguracji), z podaniem zgodności z oceną automatyczną. Kryteria są zapisane w `scripts/fidelity.py` (komenda `selftest` sprawdza je na przykładach dobrych i złych); plik jest zamrażany przed pomiarem (skrót SHA-256 i znacznik w repozytorium). Odpowiedź zawierająca niepodmieniony znacznik maskowania (np. `<IP_1>`) jest zawsze błędna (rodzaj błędu: wyciek znacznika).

## 4. Konfiguracje

- Trzy warunki, każdy w osobnym kontenerze z tego samego obrazu (wersja v10): **A** bez podpowiedzi formatu, maskowanie włączone; **B** z podpowiedziami dla T (`persona/hints-T.json`), maskowanie włączone; **N** z podpowiedziami dla T, maskowanie wyłączone (ocena wpływu maskowania). Oczekiwanie bez rozstrzygnięć z góry: porównania A z B (wpływ podpowiedzi) i B z N (wpływ maskowania).
- Podpowiedzi dla T są pisane raz, na podstawie dokumentacji polecenia i faktów persony, **bez poprawiania po obejrzeniu wyników na T**. Poprawianie dozwolone wyłącznie na zbiorze D.
- Stałe: model `ministral-8b-2512`, temperatura 0,1, maks. 256 tokenów, limit czasu zapytania 8 s, pamięć podręczna wyłączona, każde polecenie w nowej sesji (próby niezależne), kolejność losowa.
- Opcjonalnie (czynniki dodatkowe): temperatura 0,7 i model 14B; w tych testach pisać „w przeprowadzonych testach nie stwierdzono wpływu” albo podać zaobserwowaną różnicę z przedziałem ufności, nigdy „wpływu nie ma”.

## 5. Liczba prób

30 niezależnych sesji na polecenie na konfigurację. Przy każdym wyniku podawana jest liczba prób.

## 6. Zamrożenie

Przed pomiarem: commit i znacznik w repozytorium (np. `protokol-v1`), skróty SHA-256 plików `llm.env` (prompt), `persona/hints.json`, listy poleceń T, plików kontroli automatycznych, skrót obrazu Docker. Wartości zapisane w dzienniku zmian.

## 7. Analiza i raportowanie

- Odsetek poprawnych odpowiedzi z 95% przedziałem Wilsona dla każdego polecenia i zbiorczo (zbiór T oraz osobno D).
- Porównanie A i B testem dokładnym Fishera (zbiorczo i dla poleceń), z podaniem liczby prób i rozmiaru efektu.
- Tabela rodzajów błędów w konfiguracjach A i B.
- Opóźnienie: mediana, p90, maks na polecenie i zależność od długości odpowiedzi (tokeny lub znaki).
- Opis ograniczeń: zbiór poleceń niewielki, automatyczna ocena, jeden model dostawcy, jedna wersja API w danym dniu.

## 8. Odstępstwa

Każde odstępstwo od protokołu (zmiana polecenia, ponowienie serii, awaria API) jest zapisywane w dzienniku z datą, powodem i skutkiem dla analizy.
