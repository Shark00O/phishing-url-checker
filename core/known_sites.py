"""Popular sites that people share every day. A link to one of them is not a strange link.

This says nothing about a page on the site. The URL checks still run on every link. The
list joins popular Indian sites with the MIT licensed npm package top-sites 1.1.230.
"""

SITES = """
123rf.com 1mg.com 20minutos.es 3ds.com 99acres.com aajtak.in abc.com abc.es abc.net.au
abcnews.com abhibus.com about.com abril.com.br academia.edu acko.com
adanielectricity.com adda247.com airbnb.co.in airbnb.com airindia.com ajio.com
akasaair.com alexa.com alibaba.com alicdn.com aliexpress.com aljazeera.com amarujala.com
amebaownd.com anandabazar.com android.com aol.com apache.org apna.co apollo247.com
apspdcl.in apsrtconline.in arxiv.org as.com asianetnews.com bajajallianz.com
bajajfinserv.in bandcamp.com bankofindia.co.in barnesandnoble.com bbb.org bbc.co.uk
bbc.com bescom.co.in bfmtv.com bharatmatrimony.com bharatpe.com bhaskar.com
bhimupi.org.in billboard.com billdesk.com bing.com bloglovin.com bloomberg.com
booking.com bookmyshow.com britannica.com bseindia.com bsesdelhi.com businessinsider.com
buzzfeed.com byjus.com ca.gov cambridge.org canada.ca canva.com careers360.com
cashfree.com cbc.ca cbsnews.com cdc.gov centralbankofindia.co.in change.org chatgpt.com
cibil.com cisco.com clarin.com cleartrip.com cloudflare.com cnbc.com cnet.com cnil.fr
cnn.com collegedunia.com columbia.edu confirmtkt.com cornell.edu correios.com.br
corriere.it coursera.org creativecommons.org cred.club cricbuzz.com croma.com
dailymail.co.uk dailymail.com dailymotion.com decathlon.in deccanherald.com deezer.com
deloitte.com depositphotos.com detik.com devfolio.co digg.com digit.in dinamalar.com
discord.com discord.gg disney.com disqus.com district.in divyabhaskar.co.in dmart.in
doi.org dream11.com dreamstime.com dw.com ebay.co.uk ebay.com ecomexpress.in
economist.com edx.org eenadu.net ekartlogistics.com elmundo.es elpais.com engadget.com
esakal.com espncricinfo.com estadao.com.br europa.eu eventbrite.com excite.co.jp
express.co.uk fandom.com fb.com fbsbx.com fifa.com firefox.com firstcry.com flickr.com
forbes.com foundit.in foursquare.com foxnews.com franceinfo.fr francetvinfo.fr
freecharge.in freepik.com freshersworld.com frontiersin.org ft.com g.page gadgets360.com
gati.com geeksforgeeks.org ggpht.com github.com gizmodo.com glassdoor.co.in globo.com
gmail.com go.com godaddy.com godigit.com gofundme.com goibibo.com goindigo.in goo.ne.jp
goodreads.com google.ca google.co.id google.co.jp google.com.br google.com.tw google.de
google.es google.fr google.it google.nl google.pl google.ru gradeup.co gravatar.com
gstatic.com guardian.co.uk hackerearth.com hackerrank.com harvard.edu hatena.ne.jp
hbr.org heromotocorp.com hescom.co.in hindustantimes.com hirect.in hollywoodreporter.com
home.pl hostinger.com hotmart.com hotstar.com hp.com huawei.com hubspot.com
huffingtonpost.com huffpost.com ibm.com icann.org ietf.org ig.com.br ign.com ikea.com
imdb.com indeed.com independent.co.uk india.com indiamart.com indianbank.in
indianexpress.com indiatimes.com indiegogo.com infosys.com insider.com insider.in
instamojo.com instructables.com interia.pl internshala.com iob.in iplt20.com iso.org
istockphoto.com ixigo.com jagran.com jhu.edu joomla.org jstor.org justdial.com
kannadaprabha.com karnatakabank.com keralalotteries.com khanacademy.org kickstarter.com
kompas.com kotaku.com kseb.in ksrtc.in latimes.com lavanguardia.com leetcode.com
lefigaro.fr lemonde.fr lenskart.com leparisien.fr licindia.in line.me live.com
livemint.com loc.gov lokmat.com lycos.com macrumors.com magicbricks.com mahadiscom.in
mail.ru makemytrip.com manoramaonline.com marca.com marutisuzuki.com mashable.com
mathrubhumi.com maxlifeinsurance.com meetup.com messenger.com metro.co.uk mirror.co.uk
mit.edu mobikwik.com moneycontrol.com monsterindia.com mozilla.com mozilla.org msn.com
mygov.in myvi.in nasa.gov nationalgeographic.com nature.com naukri.com naver.com
naver.jp nbcnews.com ndtv.com netvibes.com news18.com news9live.com newsweek.com
nginx.com nginx.org nhk.or.jp nih.gov nikkei.com nintendo.com noaa.gov npci.org.in
npr.org nps.gov nptel.ac.in nseindia.com nta.ac.in nydailynews.com nykaa.com nypost.com
nytimes.com oecd.org office.com offset.com ok.ru olx.in oneindia.com opera.com
oracle.com ouest-france.fr oup.com outlook.com outlookindia.com ovh.com ovhcloud.com
ox.ac.uk oyorooms.com payu.in pbs.org people.com pexels.com pharmeasy.in photobucket.com
php.net pinterest.com pixabay.com planalto.gov.br playstation.com plos.org pnbindia.in
policybazaar.com practo.com prajavani.net prnewswire.com pspcl.in psu.edu
psychologytoday.com pw.live qq.com quora.com rakuten.co.jp rambler.ru rapido.bike
razorpay.com rbc.ru rbi.org.in rblbank.com redbull.com redbus.in reg.ru
reliancedigital.in republicworld.com researchgate.net reuters.com rottentomatoes.com
rt.com rtve.es safexpress.com sagepub.com sakshi.com sakura.ne.jp salesforce.com
samsung.com sapo.pt sciencedaily.com sciencedirect.com scroll.in shaadi.com shiksha.com
shopify.com shutterstock.com si.edu simplilearn.com sky.com skype.com smh.com.au
snapdeal.com sonyliv.com soundcloud.com spicejet.com spiegel.de springer.com
sputniknews.com stackoverflow.com standard.co.uk stanford.edu starhealth.co.in
starhealth.in statista.com steampowered.com stores.jp stuff.co.nz t-online.de
taringa.net tataaig.com tatacliq.com tatadigital.com tatamotors.com tataneu.com
tataplay.com tatapower.com tcs.com techcrunch.com ted.com telegraph.co.uk terra.com.br
tes.com testbook.com theatlantic.com theguardian.com thehindu.com themeforest.net
thenai.org theprint.in thestar.com thesun.co.uk thetimes.co.uk theverge.com thewire.in
thoughtco.com tiktok.com time.com timeweb.ru tmz.com tnpdcl.org tnstc.in toppr.com
townscript.com tripadvisor.com tripadvisor.in trustpilot.com tv9kannada.com twitch.tv
twitter.com ubuntu.com ucla.edu udayavani.com udemy.com umich.edu un.org unacademy.com
unesco.org unsplash.com unstop.com uol.com.br upgrad.com uppcl.org usatoday.com usda.gov
usgs.gov usnews.com vanityfair.com variety.com vice.com vijaykarnataka.com vimeo.com
vistaprint.com vk.com vkontakte.ru vox.com vrlgroup.in vrllogistics.com w3.org
wallpapers.com walmart.com washingtonpost.com waze.com wbsedcl.in webex.com webmd.com
weforum.org weibo.com welt.de whitehouse.gov who.int wikia.com wikihow.com wikimedia.org
wikipedia.org wiktionary.org wiley.com wipro.com wired.com wordpress.org workindia.in
wsj.com www.gov.br www.gov.uk x.com xda-developers.com xpressbees.com yahoo.co.jp
yahoo.com yandex.com yandex.ru yatra.com yelp.com youtube.com ytimg.com zee5.com
zendesk.com zeptonow.com zoom.us
"""
KNOWN_SITES = frozenset(SITES.split())
