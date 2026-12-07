# Profile 2.4 — audit voor ImpressCMS 2.1 (branch `2.1-dev`)

*Statische analyse, 7 december 2026. Getoetst tegen een kloon van `ImpressCMS/impresscms@2.1-dev`. Lint met PHP 8.4. Items gemarkeerd met **(verifiëren)** moeten nog met een PoC op een testinstallatie bevestigd worden. Daarna zijn de fixes getest op een lokale 2.1-installatie (PHP 8.4, MariaDB 10.11): zie sectie E.*

## Verdict

- **Werkt niet op 2.1.** `index.php` en `blocks/blocks.php` geven een parse error op PHP 8. `icms_getPreviousPage()` bestaat niet meer in 2.1, en een zestigtal foutpaden roepen die functie aan.
- **Niet veilig.** Elk front-end-endpoint dat `icms_ipf_Controller::storeFromDefaultForm()` gebruikt, laadt het object via de primaire sleutel uit `$_POST` en zet **alle** objectvelden uit `$_POST` (mass assignment). Ownership wordt nergens gecontroleerd. Daaruit volgen tientallen IDOR's. Daarnaast vonden we een arbitrary file delete, een CSRF-keten die tot overname van een account leidt, en een privilege escalation van module-admin naar webmaster.
- Van de eerder gemelde issues is er geen enkel opgelost (zie onderaan).

---

## A. Compatibiliteit met ImpressCMS 2.1

### Blokkerend

| # | Probleem | Locatie | Fix |
|---|----------|---------|-----|
| C1 | Geneste ternary zonder haakjes geeft een **fatale parse error** op PHP ≥ 8.0. Daardoor laadt de profielpagina (`index.php`) niet, en evenmin het blokkenbestand. | `index.php:331`, `blocks/blocks.php:52` | `return $a <=> $b;` of de ternary tussen haakjes zetten |
| C2 | `icms_getPreviousPage()` is uit de core verwijderd (bestaat nergens meer in 2.1-dev). Elke aanroep geeft *Call to undefined function*. Dat gebeurt vooral in permissie- en foutpaden, ook in `header.php:76/79`. | `header.php`, `index.php`, `audio.php`, `pictures.php`, `videos.php`, `tribes.php`, `friendship.php`, `configs.php`, `search.php`, `edituser.php`, `class/ConfigsHandler.php`, `class/PicturesHandler.php` | Vervangen door `icms_get_page_before_form()` / `icms::$urls['previouspage']` (en die valideren, zie S-redirect), of een module-helper toevoegen |
| C3 | `ProfileHandler::search()` geeft `''` terug bij nul resultaten. `search.php` roept daarna `array_keys($users)` aan, wat op PHP 8 een **TypeError** geeft. | `class/ProfileHandler.php:116`, `search.php` | `$users = $profiles = [];` |
| C4 | `insert(&$obj, …)`/`delete(&$obj, …)` zijn niet compatibel met de signaturen van `Icms\Ipf\Handler`: **fatal bij het laden van de klasse**, dus de module installeert niet. *(gevonden bij de lokale test)* | `class/FieldHandler.php`, `class/ProfileHandler.php`, `class/RegstepHandler.php` | `&` weghalen |
| C5 | OpenID is uit 2.1 verwijderd: `_US_ALLOWVIEWEMAILOPENID`/`_US_OPENID_FORM_CAPTION` bestaan niet meer, dus de installatie stopt met *Undefined constant*. *(lokale test)* | `include/onupdate.inc.php`, `$icmsConfigAuth['auth_openid']` in 4 bestanden | Velden alleen aanmaken als de constanten bestaan; `!empty(...)` |
| C6 | WideImage zit in 2.1 als Composer-pakket in de namespace `WideImage\`; de globale klasse `WideImage` bestaat niet meer. Een foto- of tribe-upload crasht daardoor. *(lokale test)* | `class/PicturesHandler.php`, `class/TribesHandler.php` | Helper `profile_loadImage()` |
| C7 | `$modules\|count` en `\|@count` op niet-toegewezen templatevariabelen roepen `count(null)` aan: fatal op het **eigen profiel**. Ook `$member_handler` (een global die niet meer bestaat) op het profiel van een ander, en `count($int)` in `admin/user.php`. *(lokale test)* | `templates/profile_index.html`, `templates/profile_tribes.html`, `index.php`, `admin/user.php` | Truthiness-check; `icms::handler('icms_member')`; `$user_count > 0` |
| C8 | `isAdmin()` zonder module-id gebruikt `$GLOBALS['xoopsModule']`, dat in 2.1 niet meer bestaat, en controleert dan de system-module. Module-admins verliezen zo hun rechten in de module (fail-safe, maar functioneel kapot). *(lokale test)* | `edituser.php`, `include/forms.php`, `class/Field.php`, `class/PicturesHandler.php`, `search.php`, `userinfo.php` | Helper `profile_userIsModuleAdmin()` |

### Overige 2.1/PHP 8-aandachtspunten

- **Class-aliases:** alle gebruikte `icms_*`-klassen resolven via `libraries/Icms/aliases.php` / de autoloader. Daar is dus geen actie nodig. Wel hangen de BC-aliases af van de lopende PSR-4-migratie. Op termijn is het beter om naar `\Icms\…` te migreren.
- `class/Smartuser.php` breidt `IcmsPersistableObject`/`IcmsPersistableObjectHandler` uit (bestaan niet) en gebruikt een PHP 4-constructor. Het wordt alleen geladen door `admin/finduser.php`, dat niet in het adminmenu staat (het menu verwijst naar `system findusers`) en op 2.1 crasht: **beide verwijderen** (zie ook S18).
- `include/forms.php:25`: in `getRegisterForm()` staat een optionele parameter vóór een verplichte (deprecation).
- `Field::getOutputValue()`: `in_array($key, $value)` geeft een TypeError als `$value` geen array is (checkbox/select_multi met gecorrumpeerde of mass-assigned data).
- `Tribes::isMember()`: `$tribeusers` blijft ongedefinieerd bij een onbekende `security`-waarde (warning). Die waarde is via mass assignment te zetten.
- `Icms\Core\DataFilter::addSlashes(string $text)` is nu strikt getypeerd. Een array in `$_REQUEST['uname']`/`['email']` (`search.php`) geeft een TypeError.
- Talloze `$_REQUEST[...]`/`$_POST[...]` zonder `isset` (bijv. `search.php` `sortby`/`order`) geven *Undefined array key*-warnings.
- `changepass.php`/`edituser.php` kappen wachtwoorden stil af op 32 tekens. Dat is niet nodig met de huidige hash, en het sluit gebruikers met langere wachtwoorden buiten bij het wijzigen.
- Flash-gebaseerde audio-/videospeler (`dewplayer.swf`, `<embed … youtube.com/v/…>`): Flash bestaat niet meer, dus deze functionaliteit is dood. Vervangen door `<audio>` en een YouTube-`iframe` (zonder Flash ontstaat ook geen XSS-oppervlak).
- Smarty is in 2.1 nog v2, dus de templates zijn compatibel.

---

## B. Security-bevindingen

Ernst: **K** = kritiek, **H** = hoog, **M** = middel, **L** = laag.

### Hoofdoorzaak: mass assignment + IDOR via `storeFromDefaultForm`

`Icms\Ipf\Controller::storeFromDefaultForm()` (2.1-dev) doet het volgende:
1. `$this->handler->get((int)$_POST[keyName])`: laadt **elk** bestaand object op ID.
2. `postDataToObject()`: `setVar()` voor **alle** vars van het object uit `$_POST`, ook velden die met `hideFieldFromForm()` "verborgen" zijn (`uid_owner`, `status`, `approved`, `suspension`, `backup_email`, …).
3. Opslaan, zonder ownership- of veldwhitelist.

De module roept dit aan op de user-side zonder voorafgaande `userCanEditAndDelete()` en zonder de eigenaar te forceren. Het enige wat de aanvaller nodig heeft, is een geldig CSRF-token uit zijn eigen sessie (te halen uit elk formulier op de site).

| ID | Ernst | Endpoint | Aanval | Impact |
|----|-------|----------|--------|--------|
| S1 | **K** | `index.php` op `addfriendship` (`:71`) | POST `friendship_id=0, friend1_uid=<ik>, friend2_uid=<slachtoffer>, status=2` | Direct een **geaccepteerde** vriendschap met wie dan ook. Daarmee omzeil je de privacy-instelling *Friends only* voor foto's, audio, video, tribes en bijdragen (`ConfigsHandler::userCanAccessSection`). Met `friendship_id=<X>` overschrijf je ook bestaande vriendschappen van anderen. |
| S2 | **H** | `index.php?uid=<slachtoffer>` op `editfriendship` (`:82`) | De check `friend2_uid == $uid` gebruikt `$uid` uit **`$_GET['uid']`** (het bekeken profiel), niet de ingelogde gebruiker | Vriendschapsverzoeken accepteren of weigeren **namens** iemand anders. Bovendien ontbreekt een `break` (issue #8), waardoor de code doorvalt in `default`. |
| S3 | **H** | `pictures.php` op `addpictures` (`:113`) | POST `pictures_id=<van ander>` met nieuwe `title`/`private`/`uid_owner` | Foto's van anderen wijzigen of kapen. De "url mag niet wijzigen"-check vergelijkt `$_POST['url']`, maar IPF gebruikt `$_POST['url_url']`/`delete_url`, dus die check is te omzeilen. Met `delete_url=1` ontkoppelt de controller het fotobestand van het slachtoffer (`unlink`). |
| S4 | **H** | `audio.php` op `addaudio` (`:77`), `videos.php` op `addvideos` (`:76`) | Idem met `audio_id`/`videos_id` | Audio en video van anderen wijzigen of kapen. Geen `userCanSubmit()`-check: voor video's werkt zelfs **anoniem** (er is geen upload-limit-check). |
| S5 | **K** | `audio.php` op `addaudio` + `del` | `url` is `XOBJ_DTYPE_TXTBOX` en wordt ongefilterd mass-assigned: `url=../../../mainfile.php`. Eigen item daarna verwijderen: `AudioHandler::afterDelete()` doet `@unlink(getImagePath().$url)` (`class/AudioHandler.php:127`) | **Arbitrary file delete** voor iedere geregistreerde gebruiker, bijv. `mainfile.php` (de site valt terug op de installer, wat tot volledige overname leidt). Via S4 kun je ook de `url` van andermans item laten wijzen naar een bestand dat bij verwijdering door admin/eigenaar wordt gewist. |
| S6 | **K** | `tribes.php` op `addtribeuser` (`:205`) | Geen enkele check. POST `tribe_id=<besloten tribe>, user_id=<ik>, approved=1, accepted=1` | Lid worden van elke tribe, ook *invitation only* of *approval*, en daarmee de besloten inhoud lezen. Ook andere gebruikers toevoegen, of bestaande `tribeuser_id`'s wijzigen. |
| S7 | **K** | `tribes.php` op `deltribeuser` (`:233`), `$userCanEditAndDelete` op `:178` | Zonder `tribes_id` wordt `$userCanEditAndDelete = ($real_uid == $uid)`, en `$uid` is standaard de ingelogde gebruiker zelf, dus altijd *true* | Iedere ingelogde gebruiker kan **elk lidmaatschap of elke uitnodiging** van elke tribe verwijderen. |
| S8 | **H** | `tribes.php` op `addtribes` (`:259`) | POST `tribes_id=<van ander>, uid_owner=<ik>` | Een tribe van iemand anders kapen (eigenaar worden). Daarna kun je hem verwijderen (`del`), inclusief alle topics en posts. |
| S9 | **H** | `tribes.php` op `addtribepost`, `deltribepost`, `toggleclose`, `edittribeuser` | `$isOwner` wordt berekend uit de **door de aanvaller gekozen** `tribes_id` (`:186`). Er wordt niet gecontroleerd of post, topic of tribeuser tot die tribe behoort. | Wie een eigen tribe aanmaakt, kan met `tribes_id=<eigen>` **elke post** in elke tribe wijzigen of verwijderen, topics sluiten en tribeusers van andere tribes goedkeuren. Daarnaast kun je met `poster_uid` mass-assignment posts op naam van anderen zetten, en als lid van tribe A posten in een topic van tribe B. |
| S10 | **M** | `configs.php` op `addconfigs` (`:84`) | De check vergelijkt alleen `$_POST['config_uid']` met jezelf. `configs_id` mag van een ander zijn, en `suspension`/`status`/`backup_email`/`backup_password` worden mass-assigned. | De privacy-config van een andere gebruiker overschrijven of kapen. Het eigen e-mailadres zetten zonder verificatie of uniciteitscheck (`afterSave` herstelt `backup_email`). |

### Overige bevindingen

| ID | Ernst | Locatie | Beschrijving |
|----|-------|---------|--------------|
| S11 | **K** | `changemail.php` | (a) Geen `icms::$security->check()` op de POST, dus CSRF: de aanvaller zet `newemail` van het slachtoffer op zijn eigen adres. (b) De bevestigingssleutel is `md5(substr(pass, 0, 5))`. In 2.1 begint elke hash met `$23$5` (`'$'.$enc_type.'$'.$iterations`), dus de sleutel is **voor iedereen dezelfde constante**. Het slachtoffer daarna een GET `changemail.php?code=<const>&oldmail=x` laten laden (bijv. via `<img>`) zet het e-mailadres om. Vervolgens "wachtwoord vergeten": **accountovername**. Een gebruiker kan zo ook zijn eigen e-mailadres op een niet-geverifieerd of reeds gebruikt adres zetten. |
| S12 | **H** | `edituser.php:29/39/50`, `admin/user.php` op `save` (`:74`) | `icms::$user->isAdmin()` zonder argument controleert het admin-recht voor de **huidige module** (profile). Een niet-webmaster met profile-adminrechten kan via `edituser.php` (front) of `admin/user.php?op=save` het wachtwoord, e-mailadres en level van een **webmaster** wijzigen. `admin/user.php` `edit` blokkeert dat (`:64`), `save` niet. Dat is privilege escalation naar volledige site-admin. |
| S13 | **H** | `class/Field.php:202` (textarea/dhtml) | `undoHtmlSpecialChars()` maakt de escaping van `getVar()` ongedaan, waardoor user-HTML ongefilterd op het profiel komt. Dat is **stored XSS** voor elke gebruiker die een bewerkbaar textarea-veld heeft (standaard: `bio`). |
| S14 | **H** | `class/Field.php:295` `getValueForSave`, `:266` url, `:269` location | **Gemelde stored XSS (HackerOne #1080689 / issue #7) is niet opgelost**: `getValueForSave()` geeft voor de meeste types de ruwe invoer terug. `url` gaat door `makeClickable(formatURL())`. `location` staat ongeëncodeerd in `href="http://maps.google.com/?q=…"`. Waarden van select/radio/checkbox worden niet tegen de opties gevalideerd. |
| S15 | **M** | `register.php:56-62`, `:42` | Tijdens registratie worden **alle** profielvelden uit `$_POST` in de sessie gezet, ongeacht stap, `field_register` of `field_edit`. Met de standaardvelden kun je zo bijv. `rank` (speciale rang zoals "Webmaster"), `posts` (en daarmee de avatar-minposts omzeilen) en `user_regdate`/`last_login` zelf zetten. `step` wordt niet gecast of gevalideerd. Een directe POST met `step>0` slaat de controles van stap 0 over (captcha, `userCheck`) **(verifiëren)**. Daarnaast wordt het wachtwoord in platte tekst gemaild (`X_USERPASSWORD`). |
| S16 | **M** | `edituser.php` op `avatarchoose` (`:215`) | `user_avatar` mag elk bestaand bestand onder `uploads/` zijn, bijv. de privéfoto of `cavt…`-avatar van iemand anders. Bij de volgende avatarwissel wordt het "oude" bestand ge-`unlink`t: **verwijderen van willekeurige bestanden onder `uploads/`**. Bovendien vergelijkt de padcheck een `realpath` met forward slashes tegen `ICMS_UPLOAD_PATH`, wat op Windows niet betrouwbaar is. |
| S17 | **M** | `edituser.php` op `delete` (`:110`) | Self-delete zonder tokencontrole: **CSRF verwijdert het account** van het slachtoffer (POST `op=delete&ok=1`). |
| S18 | **M** | `admin/finduser.php:28-32, :58` | `uname`, `email`, extra velden en `selected_icms_persistableobjects` gaan zonder escaping in criteria. `Criteria\Item::render()` escapet niet, dus **SQL-injectie** (alleen admin, maar via CSRF uit te lokken, want admin-GET is genoeg). |
| S19 | **M** | Alle `admin/*.php` behalve `user.php` | Geen `icms::$security->check()` op add/del/merge, en `visibility.php` voegt toe of verwijdert via **GET** (`$_REQUEST`). Dat is admin-CSRF. |
| S20 | **M** | `search.php:403` (+ `uname`/`email`/velden in `$search_url`) | `sortby` gaat ongeëncodeerd naar `icms_view_PageNav`, die de extra-args niet escapet. Dat geeft **reflected XSS** bij `limit=1` (zodra er paginering is) **(verifiëren**: er is geen globale input-filter gevonden). |
| S21 | **M** | `header.php:76-79` | De `view_group_*`-permissie gebruikt voor ingelogde niet-admins altijd de configuratie van groep *Registered Users*, niet die van de eigen groepen van de kijker. `userinfo.php` (niet-sociale modus) voert deze check **helemaal niet** uit. Dat is de IDOR uit core-issue #1081 in module-vorm: elk actief profiel is op uid op te vragen. |
| S22 | **L** | Alle user-side `del`-ops via `handleObjectDeletionFromUserSide()` | `redirect_page` komt ongevalideerd uit `$_POST`, wat een **open redirect** geeft (core-gedrag, maar de module zou de URL moeten forceren). |
| S23 | **L** | `pictures.php:126` | Redirect-URL bevat ongefilterde `$_POST['uid_owner']`. |
| S24 | **L** | `activate.php:28` | Losse vergelijking `!=` op `actkey` (type juggling). `activate.php` en `register.php` lekken bovendien via meldingen of een e-mailadres bestaat en geactiveerd is (user enumeration). |
| S25 | **L** | `index.php:52-53` | Bezoekerslog (`visitors`) slaat elke profielweergave op en toont die aan andere bezoekers. Overweeg om dat alleen aan de eigenaar te tonen (privacy/AVG). |

---

## C. Status van eerder gemelde issues

| Melding | Status in deze code |
|---------|---------------------|
| ImpressCMS/profile#7: stored XSS in profielparameter `url` (HackerOne 1080689) | **Open.** `getValueForSave()` is ongewijzigd, en daarnaast is er S13 (`undoHtmlSpecialChars`). |
| ImpressCMS/profile#8: missing `break` | **Open.** `index.php` `editfriendship` valt door in `default` (onderdeel van S2). |
| ImpressCMS/impresscms#1081: IDOR `userinfo.php?uid=` | In de core als "by design voor 1.x, op te lossen in 2.0" gesloten. De module repliceert het gedrag (S21) en voegt veel ernstigere IDOR's toe (S1–S10). |

---

## D. Aanbevolen aanpak

1. **Blokkers voor 2.1:** C1–C3 oplossen (parse errors, `icms_getPreviousPage`, search), daarna `Smartuser.php` en `admin/finduser.php` verwijderen.
2. **Structurele fix voor IDOR en mass assignment:** maak één helper (bijv. `profile_storeOwned($handler, array $allowedFields, callable $authorize)`) die:
   - het object laadt op ID;
   - bij een bestaand object `userCanEditAndDelete()` afdwingt;
   - eigenaarsvelden (`uid_owner`, `friend1_uid`, `poster_uid`, `config_uid`, `user_id`) **server-side** zet;
   - alleen een expliciete whitelist van velden uit `$_POST` overneemt (nooit `status`, `approved`, `accepted`, `suspension`, `backup_*`, `url` bij audio, `tribe_id` of `topic_id` zonder relatiecheck).

   Gebruik die helper overal in plaats van `storeFromDefaultForm()` op de user-side.
3. **Tribes:** alle `$isOwner`/`$userCanEditAndDelete`-beslissingen afleiden van het **doelobject** (post, topic, tribeuser, dan de bijbehorende tribe), niet van `tribes_id` uit de request.
4. **Bestandspaden:** `url` bij audio nooit uit POST overnemen. Bij elke `unlink` het pad met `basename()` plus `realpath()` binnen de uploadmap valideren.
5. **changemail.php:** `security->check()` toevoegen, een random token (`bin2hex(random_bytes(16))`) per aanvraag opslaan met verloopdatum, en `userCheck()` uitvoeren op het nieuwe adres.
6. **Admin-rechten op accounts:** `isAdmin()` vervangen door een expliciete check. Een niet-webmaster mag geen accounts uit de webmastersgroep wijzigen, op zowel de front- als de admin-`save`.
7. **XSS:** `getValueForSave()` per type laten valideren. Output escapen, voor textarea via `DataFilter::checkVar(…, 'html', 'output')` (HTMLPurifier) en zonder `undoHtmlSpecialChars`. `location` via `urlencode()`, `url` alleen met `http`/`https`-scheme.
8. **CSRF:** tokencontrole op alle state-wijzigende acties (`edituser` delete, `changemail`, alle admin-ops). Muteren via GET verbieden (`visibility.php`).
9. Regressietests (PHPUnit staat in 2.1 klaar) voor de ACL-beslissingen van S1–S12.

---

## E. Lokale test van de fixes

Lokale ImpressCMS `2.1-dev`-installatie (PHP 8.4, MariaDB 10.11) met de module geïnstalleerd via het adminpaneel. De testgebruikers zijn alice, bob, carol (gewone leden) en modadmin (module-admin, geen webmaster). Elke aanval is als echte HTTP-request met geldig token uitgevoerd; daarna is de database gecontroleerd. Alle **84 checks slagen**, positieve controles (eigenaar of admin mag het wel) inbegrepen.

| Gebied | Checks | Getest |
|---|---|---|
| S10 privacy-instellingen | 9 | configs van een ander via `config_uid`/`configs_id`, zichzelf schorsen, ongeldige status, module-admin schorst |
| S1/S2 vriendschappen | 7 | vervalste `friend1_uid`/`status`, dubbel verzoek, onbekende gebruiker of jezelf, accepteren door verzender of buitenstaander, verwijderen door buitenstaander |
| S4 video's | 6 | bewerken/verwijderen van andermans video, `uid_owner` meesturen, XSS in `youtube_code` |
| S8 tribes | 7 | eigenaar vervalsen, andermans tribe bewerken/verwijderen, ongeldig `security`-niveau |
| S6/S7 lidmaatschappen | 12 | iemand anders toevoegen, zelf goedkeuren (ook via een eigen `tribes_id`), invitation-tribe binnendringen, uitnodiging van een ander accepteren, leden van een ander verwijderen |
| S9 tribe-berichten | 9 | posten in een vreemde tribe via `tribes_id`/`topic_id`, bewerken, sluiten en verwijderen van andermans topic |
| S3 foto's | 7 | bewerken/verwijderen van andermans foto, `url`/`uid_owner` wijzigen, upload naar de primaire sleutel; thumbnails via WideImage |
| S4/S5 audio | 6 | `url` uit de request, path traversal bij verwijderen (`mainfile.php` blijft staan) |
| S11 e-mailwijziging | 8 | zonder token, adres van een ander account, oude md5-code, verkeerde code, code van een ander, eenmalig gebruik; echte mail via SMTP |
| S12/S17 accounts | 13 | module-admin wijzigt/verwijdert webmaster (front + admin), gebruiker wijzigt ander account, zelf verwijderen zonder token |

Tijdens de test gevonden en opgelost, naast C4–C8:
- `changemail.php`: de nieuwe `userCheck()`-aanroep weigerde elke wijziging, omdat 2.1 dan ook de loginnaam valideert. Daarnaast werd de bevestigingscode niet gewist, omdat een GET-request zonder `force` niet mag schrijven; de link was daardoor herbruikbaar.
- `profile_restrictPostToFields()`: de IPF-controller accepteert een upload zowel als `$_FILES['upload_<veld>']` als `$_FILES['<veld>']`. Beide namen worden nu geblokkeerd voor velden buiten de whitelist, ook voor de primaire sleutel.
- `videos.php`, `audio.php`, `pictures.php`: `?videos_id=<id van een ander>` gaf een eindeloze redirect-lus (bestaande bug).
- `register.php`: `Label::render()` gaf een TypeError bij een categorie zonder beschrijving.

Bug in de core (`2.1-dev`), niet in deze module: als een module-installatie mislukt, roept `modules/system/admin/modulesadmin/modulesadmin.php:239` `$module->name()` aan, dat niet bestaat. De echte installatiefout wordt daardoor verborgen.

Niet getest of nog open: S13–S16 en S18–S25 (onder andere XSS in `Field.php`, mass assignment bij registratie, `avatarchoose`). `tribes.php?op=toggleclose` wijzigt nog via GET zonder token (CSRF); de rechtencheck klopt wel.
