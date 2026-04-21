# Router - Costache Ovidiu-Stefan 323CC

## 1. FORWARDING
Procesul de forwarding respecta pasii standard pentru IPv4, ca in laboratorul 4. Cand routerul primeste un pachet,
verifica daca checksum este valid, daca este incorect, pachetul este aruncat. Urmeaza sa se verifice si sa se
decrementeze TTL. Daca pachetul expira, adica TTL <= 1, este oprit si se intiarce catre sursa un mesaj de
eroare de tip ICMP. Daca pachetul este valid, se cauta ruta optima in tabela de rutare, se recalculeaza checksum
si la final adresele MAC sunt actualizate in header-ul Ethernet inainte de a trimite pachetul mai departe pe
interfata corecta.

In `Screenshot1.png` se observa ca functia de forwarding se respecta in urma comenzii ping de la host0 la
host1. In Wireshark se vede traseul pachetului.

## 2. LPM OPTIMIZAT
Ca sa optimizez functia `get_best_route`, am facut cu cautare binara pentru ca nu stapanesc arborii si grafurile
de la SDA, avand o complexitate de O(logN).
Tabela de rutare este sortata la inceputul programului folosind Merge Sort cu O(NlogN) pe toate cazurile.
Functia de comparare sorteaza intrarile crescator dupa prefix, iar prefixele egale crescator dupa masca.
Merge Sort este adaptat de pe Geeks for Geeks, iar algoritmul de LPM este cel din laboratorul 4, dar
rescris ca sa functioneze pe cautare binara. Cand este gasita o potrivire, este memorata, dar algoritmul
mai cauta in jumatatea dreapta, in cazul ca va gasi ceva mai bun.

## 3. ARP
Tabela statica este inlocuita cu ARP dinamic. Daca nu se stie MAC-ul pentru interfata calculata din tabela
de rutare, routerul pune pachetul intr-o coada de asteptare. Construieste un mesaj de tip ARP Request si
trimite pe acea interfata pentru a afla MAC-ul asociat IP-ului next hop.
Cand primeste ARP Reply, routerul retine noua adresa in tabela sa ARP. Dupa, parcurge coada de asteptare,
pachetele care asteptau acest MAC sunt deblocate, primesc noul MAC in headerul Ethernet si sunt trimise
mai departe, in timp ce pachetele care inca asteapta sunt reintroduse in coada. Routerul raspunde cu
ARP Reply daca un alt host trimite un request care sa vizeze una dintre interfetele sale.

In `Screenshot3.png` se observa mesajul initial request "Who has 192.168.1.2, Tell 192.168.1.1" urmat de
reply. Schimbul apare in urma stergerii tabelei ARP si un prim ping in terminal.

## 4. ICMP
Erorile sunt tratate in `send_icmp_error`. Se construieste un pachet ICMP de la zero. Functia incapsuleaza
in noul payload headerul IP din pachetul original aruncta si primii 8 bytes din payloadul initial si
seteaza noile antete IP si Ethernet, inversand MAC urile si IP urile.
Routerul trimite TE (type 11, code 0) cand expira TTL si DU (type 3, code 0) cand functia de LPM nu gaseste
o ruta valida. Pachtele Echo Req se preiau in place si sunt modificate direct in buffer prin schimbarea
tipului in Echo Reply (type 0), recalculeaza checksum si inverseaza adresele si returnate expeditorului.

In `Screenshot4.png` se observa operatia de Time Limit Exceeded. Am folosit `ping -c 1 -t 1 h1` pentru
a forta un pachet sa fie trimis cu TTL = 1 si am testat si functionalitatea de Destination Unreachable
printrimiterea catre o adresa inexistenta.