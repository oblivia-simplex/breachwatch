"""Outlet provenance by domain: where a news outlet is based and who controls it.

Used to tag GDELT articles (payload `outlet_country`, `outlet_affiliation`),
whose own `sourcecountry` is unreliable (it put bleepingcomputer.com in Russia
and aljazeera.net in Israel). The table covers the domains GDELT returned with
two or more kept articles by December 2026 (about 86% of records), plus the
outlets of the news feeds. Affiliation values are news_rss.AFFILIATIONS:

* state: state-owned or -controlled (including de facto authorities' media)
* public: public broadcaster or agency claiming editorial independence
* independent: privately owned, including government- or party-aligned
  private media (noted in comments where the alignment is strong)
* exile: diaspora or opposition media
* foreign_funded: funded by another government (VOA, RFE/RL, RFA)
* vendor: owned by a security company
* cert: government CERT or cyber agency

Countries are where the outlet is based (RFE/RL services: Prague), not the
audience. Domains are matched by suffix, so "sina.com.cn" covers
"finance.sina.com.cn"; unlisted domains are "unknown".
"""

UNKNOWN = ("unknown", "unknown")

_TABLE = """
# --- United States / UK / Western Europe
bankinfosecurity.com US independent
govinfosecurity.com US independent
databreachtoday.com US independent
darkreading.com US independent
bleepingcomputer.com US independent
securityweek.com US independent
csoonline.com US independent
scmagazine.com US independent
scworld.com US independent
cyberscoop.com US independent
esecurityplanet.com US independent
govtech.com US independent
nextgov.com US independent
therecord.media US vendor
threatpost.com US vendor
databreaches.net US independent
krebsonsecurity.com US independent
techcrunch.com US independent
wired.com US independent
zdnet.com US independent
betanews.com US independent
androidheadlines.com US independent
techtimes.com US independent
biztoc.com US independent
yahoo.com US independent
forbes.com US independent
bloomberg.com US independent
cnn.com US independent
nbcnews.com US independent
foxnews.com US independent
foxbusiness.com US independent
newsweek.com US independent
politico.com US independent
thehill.com US independent
washingtonexaminer.com US independent
breitbart.com US independent
zerohedge.com US independent
naturalnews.com US independent
nationalinterest.org US independent
globalsecurity.org US independent
strategypage.com US independent
upi.com US independent
qz.com US independent
ibtimes.com US independent
hngn.com US independent
benzinga.com US independent
pymnts.com US independent
americanbanker.com US independent
jdsupra.com US independent
prnewswire.com US independent
cointelegraph.com US independent
digitaljournal.com CA independent
biometricupdate.com CA independent
al-monitor.com US independent
themedialine.org US independent
middleeastmonitor.com GB independent
nknews.org KR independent
theregister.com GB independent
techradar.com GB independent
infosecurity-magazine.com GB independent
computing.co.uk GB independent
computerweekly.com GB independent
itpro.co.uk GB independent
cybersecurityintelligence.com GB independent
theguardian.com GB independent
dailymail.co.uk GB independent
mirror.co.uk GB independent
dailystar.co.uk GB independent
ibtimes.co.uk GB independent
elaph.com GB independent
bbc.com GB public
bbc.co.uk GB public
dw.com DE public
finanznachrichten.de DE independent
euronews.com FR independent
politico.eu BE independent
thenextweb.com NL independent
welivesecurity.com SK vendor
heimdalsecurity.com DK vendor
news.softpedia.com RO independent
# --- US-government-funded and exile media
voanews.com US foreign_funded
voachinese.com US foreign_funded
voacantonese.com US foreign_funded
rfa.org US foreign_funded
radiofarda.com CZ foreign_funded
svoboda.org CZ foreign_funded
rferl.org CZ foreign_funded
currenttime.tv CZ foreign_funded
epochtimes.com US exile
theepochtimes.com US exile
ntdtv.com US exile
renminbao.com US exile
aboluowang.com US exile
iranintl.com GB exile
radiozamaneh.com NL exile
charter97.org PL exile
# --- China (PRC), Hong Kong, Taiwan, Singapore
people.com.cn CN state
xinhuanet.com CN state
news.cn CN state
chinadaily.com.cn CN state
globaltimes.cn CN state
huanqiu.com CN state
cgtn.com CN state
chinanews.com.cn CN state
ecns.cn CN state
china.com.cn CN state
qianlong.com CN state
stdaily.com CN state
stcn.com CN state
jschina.com.cn CN state
sina.com.cn CN independent
163.com CN independent
qq.com CN independent
china.com CN independent
zol.com.cn CN independent
chinaz.com CN independent
leiphone.com CN independent
itbear.com.cn CN independent
3dmgame.com CN independent
eastmoney.com CN independent
ithome.com CN independent
cnbeta.com.tw CN independent
4hou.com CN independent
anquanke.com CN vendor
nsfocusglobal.com CN vendor
netlab.360.com CN vendor
threatbook.io CN vendor
security.tencent.com CN vendor
wenweipo.com HK state
ifeng.com HK independent
hket.com HK independent
unwire.hk HK independent
eprice.com.hk HK independent
sina.com.hk HK independent
cna.com.tw TW public
ltn.com.tw TW independent
chinatimes.com TW independent
ettoday.net TW independent
setn.com TW independent
yam.com TW independent
ithome.com.tw TW independent
zaobao.com.sg SG public
# --- Russia, Belarus, Central Asia, Caucasus
tass.ru RU state
tass.com RU state
ria.ru RU state
inosmi.ru RU state
1prime.ru RU state
sputniknews.com RU state
sputnikglobe.com RU state
sputnik.af RU state
rt.com RU state
vesti.ru RU state
rg.ru RU state
vm.ru RU state
m24.ru RU state
aif.ru RU state
lenta.ru RU state
iz.ru RU aligned
kommersant.ru RU independent
interfax.ru RU independent
rbc.ru RU independent
vedomosti.ru RU independent
vz.ru RU independent
life.ru RU independent
mk.ru RU independent
trud.ru RU independent
profile.ru RU independent
pravda.ru RU independent
ridus.ru RU independent
bfm.ru RU independent
bloknot.ru RU independent
newsru.com RU independent
runews24.ru RU independent
news.mail.ru RU independent
cnews.ru RU independent
xakep.ru RU independent
securitylab.ru RU independent
anti-malware.ru RU independent
securitymedia.org RU independent
habr.com RU independent
kaspersky.ru RU vendor
securelist.com RU vendor
securelist.ru RU vendor
sb.by BY state
knews.kg KG independent
day.az AZ independent
# --- Ukraine
korrespondent.net UA independent
24tv.ua UA independent
unian.net UA independent
focus.ua UA independent
internetua.com UA independent
tsn.ua UA independent
obozrevatel.com UA independent
liga.net UA independent
interfax.com.ua UA independent
nv.ua UA independent
pressorg24.com UA independent
kyivpost.com UA independent
dialog.ua UA independent
unn.ua UA independent
unn.com.ua UA independent
rbc.ua UA independent
ukranews.com UA independent
zn.ua UA independent
vv.com.ua UA independent
vesti-ua.net UA independent
news.online.ua UA independent
gordonua.com UA independent
glavnoe.ua UA independent
facenews.ua UA independent
eurointegration.com.ua UA independent
epravda.com.ua UA independent
# --- Israel
timesofisrael.com IL independent
jpost.com IL independent
israelnationalnews.com IL independent
haaretz.com IL independent
globes.co.il IL independent
mignews.com IL independent
newsru.co.il IL independent
israelinfo.co.il IL independent
7kanal.co.il IL independent
9tv.co.il IL independent
bokra.net IL independent
alarab.com IL independent
investing.com IL independent
# --- Iran
irna.ir IR state
mehrnews.com IR state
isna.ir IR state
tehrantimes.com IR state
tasnimnews.com IR state
farsnews.ir IR state
presstv.ir IR state
alalam.ir IR state
technoc.ir IR independent
digiato.com IR independent
ictna.ir IR independent
negaheiraniannews.ir IR independent
andishemoaser.ir IR independent
# --- Arab world
aljazeera.net QA state
aljazeera.com QA state
skynewsarabia.com AE state
albayan.ae AE state
emaratalyoum.com AE state
al-ain.com AE state
alarabiya.net SA state
aawsat.com SA aligned
okaz.com.sa SA independent
aleqt.com SA independent
alwatan.com.sa SA independent
slaati.com SA independent
akhbaregy.com SA independent
aitnews.com SA independent
ahram.org.eg EG state
akhbarelyom.com EG state
youm7.com EG state
dostor.org EG independent
shorouknews.com EG independent
vetogate.com EG independent
almasryalyoum.com EG independent
elwatannews.com EG independent
elbalad.news EG independent
el-balad.com EG independent
arabhardware.net EG independent
almanar.com.lb LB aligned
alahednews.com.lb LB independent
tayyar.org LB independent
lebanese-forces.com LB independent
annahar.com LB independent
almayadeen.net LB independent
khaberni.com JO independent
jo24.net JO independent
ammonnews.net JO independent
sarayanews.com JO independent
alanbatnews.net JO independent
albawaba.com JO independent
menafn.com JO independent
alanba.com.kw KW independent
alraimedia.com KW independent
alkhabarkw.com KW independent
aljarida.com KW independent
albiladpress.com BH independent
gdnonline.com BH independent
pnn.ps PS independent
alwatanvoice.com PS independent
palinfo.com PS independent
alquds.com PS independent
akhbarona.com MA independent
hespress.com MA independent
yabiladi.com MA independent
alwasat.ly LY independent
ennaharonline.com DZ independent
aqlame.com MR independent
annabaa.org IQ independent
26sep.net YE state
syria.news SY independent
stepagency-sy.net SY exile
rassd.com TR exile
# --- Turkey
aa.com.tr TR state
trthaber.com TR state
trtworld.com TR state
dailysabah.com TR aligned
siberbulten.com TR independent
# --- South Asia
timesofindia.indiatimes.com IN independent
economictimes.indiatimes.com IN independent
indiatimes.com IN independent
thehackernews.com IN independent
firstpost.com IN independent
indianexpress.com IN independent
newindianexpress.com IN independent
ndtv.com IN independent
news18.com IN independent
moneycontrol.com IN independent
livemint.com IN independent
businesstoday.in IN independent
business-standard.com IN independent
prokerala.com IN independent
freepressjournal.in IN independent
thehindu.com IN independent
dawn.com PK independent
tribune.com.pk PK independent
dailytimes.com.pk PK independent
propakistani.pk PK independent
dailyafghanistan.com AF independent
# --- Southeast and East Asia, Oceania
vnexpress.net VN state
vietnamplus.vn VN state
antaranews.com ID state
detik.com ID independent
rappler.com PH independent
inquirer.net PH independent
bangkokpost.com TH independent
thestar.com.my MY independent
malaymail.com MY independent
yna.co.kr KR public
koreatimes.co.kr KR independent
koreaherald.com KR independent
dailysecu.com KR independent
ahnlab.com KR vendor
netsecurity.ne.jp JP independent
security-next.com JP independent
itnews.com.au AU independent
itwire.com AU independent
arnnet.com.au AU independent
9news.com.au AU independent
rnz.co.nz NZ public
# --- Africa
techcabal.com NG independent
techpoint.africa NG independent
premiumtimesng.com NG independent
itweb.co.za ZA independent
it-online.co.za ZA independent
itnewsafrica.com ZA independent
iol.co.za ZA independent
bizcommunity.com ZA independent
techcentral.co.za ZA independent
nation.africa KE independent
# --- Latin America
globo.com BR independent
tecnoblog.net BR independent
olhardigital.com.br BR independent
infobae.com AR independent
clarin.com AR independent
segu-info.com.ar AR independent
itsitio.com AR independent
eltiempo.com CO independent
ciberseguridadlatam.com CO independent
"""


def _parse(text: str) -> dict[str, tuple[str, str]]:
    out = {}
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            domain, country, affiliation = line.split()
            out[domain] = (country, affiliation)
    return out


DOMAINS: dict[str, tuple[str, str]] = _parse(_TABLE)


def outlet(domain: str | None) -> tuple[str, str]:
    """(country ISO2, affiliation) of the outlet at `domain`, or ("unknown", "unknown")."""
    d = (domain or "").lower().strip().removeprefix("www.")
    while d:
        if d in DOMAINS:
            return DOMAINS[d]
        _, _, d = d.partition(".")
        if "." not in d:  # don't match bare TLDs like "com"
            break
    return UNKNOWN
