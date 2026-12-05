# Checklista wdrozenia honeypota w chmurze

- [ ] Klucz hosta SSH na trwalym wolumenie (zmieniajacy sie klucz przy restarcie to slad rozpoznawczy)
- [ ] Porty honeypota (22, 23, 2323) wystawione tylko na odizolowanej maszynie; prawdziwy SSH admina na innym porcie, tylko klucz, ograniczony do mojego IP
- [ ] Zablokowany ruch wychodzacy z kontenera honeypota
- [ ] Klucz API modelu tylko w zmiennej srodowiskowej lub pliku poza gitem, termin waznosci ustawiony
- [ ] Limity: zapytan na IP, dlugosc polecenia, tokenow na odpowiedz; degradacja do "command not found" przy bledzie API
- [ ] Oba warianty (baseline i hybryda) rownolegle, ta sama persona, ten sam czas
- [ ] Logi zbierane od pierwszego dnia, niezaleznie od integracji z SIEM
- [ ] Wersja modelu i data wdrozenia zapisane do opisu eksperymentu
