# Harmony Sync 0.0.1 · uzavřený test pro Huawei

**Používejte výhradně postradatelné kopie.** Počítejte s jejich ztrátou. Testujte na důvěryhodné místní síti se samostatnou instancí Syncthingu 1.27.2 nebo 2.1.2 a prázdnou cílovou složkou. Nepoužívejte osobní fotky, skutečné zálohy ani přístupové údaje.

Chování na fyzickém ARM64 zařízení, systémový výběr složky (picker), trvalá oprávnění včetně DEC a rovnocennost ochrany souborů s úrovní S2 dosud nebyly ověřeny. Aplikace uchovává soukromý klíč v soukromém prostoru aplikace. Ochrana hardwarovým úložištěm není doložena.

## Instalace a první spuštění

1. Tato uzavřená beta má aktivní ruční odesílání. Pro místní test na zařízení vývojového týmu použijte pouze instalaci ověřenou správcem pro konkrétní telefon a pokračujte krokem 3. Pro externí test vyčkejte na soukromou pozvánku. Ověřte, že váš účet a telefon mají k testu přístup. Cílem je ARM64, API 23. Dostupnost závisí na regionu účtu a na podpoře telefonu.
2. Přihlaste se pozvaným účtem v oficiálním klientovi uvedeném v pozvánce (AppTest nebo AppGallery). Přijměte účast, zkontrolujte Harmony Sync 0.0.1 a instalujte pouze nabízenou testovací verzi. Nepřeposílejte pozvánku. Nepotřebujete ladění USB ani sdílení UDID.
3. Pokud aplikaci nevidíte, máte starší instalaci s jiným podpisem nebo systém instalaci odmítne, zastavte a kontaktujte majitele. Neinstalujte laboratorní ani nepodepsaný HAP, nemažte starší instalaci a neobcházejte ochrany.
4. Otevřete Harmony Sync. Výchozí jazyk je angličtina. V **Settings** přepněte na češtinu. V **Nastavení** zkontrolujte verzi a požadavek na restart. Při požadavku na restart ukončete proces a znovu spusťte aplikaci. Pokud požadavek trvá, test ukončete.

## Jedna ruční záloha

1. V telefonu vytvořte novou složku se dvěma různými soubory, například oba soubory z přiložené složky `input` (soubor `SHA256SUMS` ponechte na počítači). Předem si na počítači uložte nezávislou kopii a spočítejte SHA‑256 obou originálů. Telefon musí mít místo na pracovní kopie.
2. V **Záloha → Nastavit počítač** zvolte **Vytvořit ID zařízení**, pokud ještě neexistuje. Přidejte toto ID do testovacího Syncthingu. V něm vytvořte samostatnou složku v režimu pouze příjem, například s ID `hs-beta`. Sdílejte ji jen s telefonem. Celkem mají být ve složce přesně dvě zařízení.
3. Zvolte **Přidat počítač**. Na důvěryhodné Wi‑Fi můžete použít **Vyplnit údaje** nebo vložit ID ze schránky. Objevený počítač není ověřený. Porovnejte celé ID, adresu a port přímo s počítačem. Při neshodě zastavte. Pokud se nic neobjeví, do telefonu zadejte celé ID počítače ověřené přímo v Syncthingu, adresu bez http://, skutečný TCP port synchronizace (ne webového rozhraní), stejné ID složky a přezdívku počítače. Klepněte na **Spárovat a ověřit**. Při nesouladu certifikátu zastavte. Neobnovujte identitu a nepřijímejte náhradní certifikát.
4. Po spárování klepněte na **Hotovo, zpět k záloze**. V **Záloze** zvolte **Vybrat složku** a potvrďte pouze testovací složku. Pokud výběr selže nebo přístup není potvrzen, dál nepokračujte. Pokud vidíte upozornění na vypnuté odesílání, zaznamenejte jej a vynechte přenos.
5. Po ověření složky zvolte **Zálohovat teď**. Nechte aplikaci v popředí a displej zapnutý. Po posledním bloku může relace ještě asi dvě minuty čekat. Nabídnutí souborů nepotvrzuje doručení. Po dokončení na počítači porovnejte počet, velikosti a SHA‑256 obou přijatých souborů s originály. Při rozdílu test ihned zastavte.

Podporován je jediný směr z telefonu do počítače a běžné soubory přímo v jedné složce. Podsložka odmítne celou dávku. Nezkoušejte šifrovanou složku, plánování, běh na pozadí, synchronizaci zpět ani obnovu z počítače. Pro první test stačí nejvýše pět spuštění. Limit 16 uložených generací zahrnuje i zahozené pokusy, které vytvořily generaci. Při `GENERATION_HISTORY_FULL` dál nezkoušejte zálohovat a nemažte data aplikace.

## Krátký test na telefonu

| Krok | Co ověřit |
|---|---|
| Otevřete obě karty. V Nastavení vyzkoušejte angličtinu, češtinu a zjednodušenou čínštinu. Vraťte se k nastavení počítače a ověřte opětovné vyhledání. | Čitelné popisky, správná ikona a verze, bez pádu. |
| Nejdřív zrušte picker, pak vyberte testovací složku. Ukončete aplikaci a restartujte telefon. | Zrušení nic nezmění. Po restartu ověřte skutečné čtení zálohou bez nového výběru. |
| Změňte testovací soubor, uložte si jeho nový hash a při záloze klepněte na **Zrušit zálohu**. | Zaznamenejte výsledek. Již předané bloky mohou dorazit. Zdroj zůstane beze změny. Respektujte požadavek na restart. Ručně spusťte další zálohu a porovnejte nové hashe. |
| Zastavte testovací Syncthing a zkuste zálohu. | Bez falešného potvrzení doručení. Po opětovném spuštění zkontrolujte poslední stav. |
| Pokud to systém umožní, odeberte přístup ke složce v nastavení telefonu. | Nová záloha nesmí číst data bez oprávnění. Pokud ovládací prvek chybí, uveďte „nelze ověřit“. |
| Před odemknutím po restartu sledujte případná oznámení. | Nahlaste odhalené údaje bez jejich obsahu. Samotné pozorování ani úspěšná záloha nedokazují S2. Posouzení úrovně ochrany vyžaduje technickou kontrolu na zařízení. |

## Hlášení a ukončení

Dohodnutým soukromým kanálem pošlete pouze verzi aplikace, model bez sériového čísla, verzi systému a Syncthingu, jazyk, číslo kroku, očekávaný a skutečný stav, stabilní kód a výsledek porovnání „shoda/neshoda“. Vynechte logy, snímky obrazovky, soubory, hashe, cesty, adresy, názvy zařízení, ID, klíče, certifikáty a celý text systémových chyb.

Zrušte běžící operaci a vyčkejte na ukončení. V **Záloze** potvrďte **Přestat zálohovat tuto složku** a případně **Zapomenout předchozí složky**. V **Záloha → Upravit počítač** odeberte počítač. V Syncthingu zrušte sdílení a odeberte testovací telefon. V systému zkontrolujte oprávnění a odinstalujte Harmony Sync až po ukončení testu. Při zablokování aplikace nejprve odpojte sdílení na počítači a nahlaste problém. Odinstalace může zničit místní identitu a historii. Kopie mimo aplikaci zkontrolujte a odstraňte samostatně, až když je nepotřebujete.
