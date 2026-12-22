"""Common Indian scam scripts in English, Hinglish and Hindi.

One word such as electricity or parcel never counts. Every script needs its own signs
together, for example a power cut, a deadline and a mobile number to call.
"""

import re
import unicodedata

from .known_sites import KNOWN_SITES
from .message_model import has_apk_link
from .phishing_checker import (
    is_official,
    link_host,
    requested_secrets,
    site_name,
)

ALWAYS, OFTEN, SOMETIMES = 60, 40, 30
CHAT_SITES = {
    "wa.me",
    "t.me",
    "telegram.me",
    "chat.whatsapp.com",
    "api.whatsapp.com",
}
COLLEGE_ENDINGS = (".ac.in", ".edu.in", ".edu")


def signs(latin, hindi=""):
    # Each sign starts at a word start. Python's \b does not work inside Hindi words.
    parts = [rf"(?<![a-z0-9])(?:{latin})"]
    if hindi:
        hindi = unicodedata.normalize("NFKC", hindi)
        parts.append(rf"(?<![\u0900-\u097f])(?:{hindi})")
    return re.compile("|".join(parts))


MOBILE = r"(?<!\d)(?:\+?91[ -]?|0)?[6-9](?:[ -]?\d){9}(?!\d)"
CALL_MOBILE = re.compile(
    r"(?:call|contact|whats ?app|phone|dial|ring|helpline|officer|executive|manager|engineer|"
    r"talk to|speak to|"
    r"sampark|baat kar|\bno\b|\bph\b|कॉल|संपर्क|सम्पर्क|फोन|बात कर|व्हाट्सएप|व्हाट्सऐप|अधिकारी)"
    rf"[^\d]{{0,60}}{MOBILE}"
    # Hinglish and Hindi put the number first: "98765 43210 par call kare"
    rf"|{MOBILE} ?(?:par|pe|ko|पर|को) (?:call|contact|whats|sampark|baat|कॉल|संपर्क|सम्पर्क|फोन|बात)"
)
# A number to text is how real banks let you block a card: "SMS BLOCK 1234 to 73..."
ANY_MOBILE = re.compile(rf"(?<!sms )(?:^|(?<=[^\d+ -]))[ +-]*{MOBILE}")
SMS_TO_MOBILE = re.compile(rf"sms [^.\n]{{0,30}}{MOBILE}")
CHAT = signs(
    r"telegram|whats ?app|wa\.me|t\.me/|dm me|inbox me|reply (?:yes|ok|1)",
    r"टेलीग्राम|व्हाट्सएप|व्हाट्सऐप|वाट्सएप",
)
APK_FILE = re.compile(r"\w\.apk(?![a-z])")
GET_APK = signs(r"(?:download|install|open) (?:\w+ ){0,3}apk\b")
GET_APP = signs(r"(?:download|install)\w* (?:\w+ ){0,3}(?:app|software|update)")
MONEY = signs(
    r"rs\b|rs\.|inr|rupees?|rupay|dollars?|bitcoin|money|payment|amount|paise|paisa|cash|lakh|\d+ ?k\b"
    r"|\d{1,3}(?:,\d{2,3})+|(?!20[23]\d\b)\d{4,6}(?!\d)",
    r"रुपय|रुपए|रुपये|पैसे|पैसा|लाख|राशि",
)
SEND = signs(
    r"send|transfer|lend|give me|need|bhej|de ?do|dedo|daal|dal do|gpay kar|paytm kar"
    r"|phonepe kar|pay kar ?d|chahiye",
    r"भेज|ट्रांसफर|दे दो|डाल दो|चाहिए|(?:पे|पेटीएम|यूपीआई) कर",
)
WARNING = signs(
    r"beware|fraudsters?|scammers?|scams\b|no such thing|(?:don'?t|do not) fall|awareness"
    r"|fake (?:call|message|sms|link|app|site|website|challan|officer|police|notice|news)"
    r"|cyber ?dost|satark|savdhan rah|if cheated|only to (?:send|pay)|not to receive"
    r"|(?:police|cbi|rbi|sbi|bank|uidai|we)\b[^.]{0,30} never",
    r"सावधान|सतर्क|जागरूक|ठग|धोखेबाज|फर्जी (?:कॉल|मैसेज|संदेश|लिंक|ऐप)",
)


POWER = signs(
    r"electric|power (?:supply|connection|will)|your power|bijl[ie]|light bill|meter"
    r"|(?:gas|png|water) (?:connection|supply|bill)|rr (?:no|number)"
    r"|(?:hes|bes|mes|ges)com|mse(?:b|dcl)|mahavitaran|tneb|tangedco|uppcl|bses|kseb|pspcl"
    r"|[ujd]h?bvn|[at][ps]spdcl|wbsedcl",
    r"बिजली|विद्युत|गैस कनेक्शन|लाइट",
)
CUT = signs(
    r"disconnect|cut|removed|stopped|suspend|kat |kaat|kat\b|band (?:ho|kar|kr)",
    r"काट|कट |बंद",
)
BILLING = signs(
    r"bill|kyc|officer|office|engineer|overdue|unpaid|arrears|tonight|aaj raat",
    r"बिल|अधिकारी|आज रात",
)
OFFICIALS = signs(
    r"cbi|ncb|narcotic|customs?\b|enforcement directorate|ed (?:officer|office|case)"
    r"|crime branch|cyber (?:cell|crime|police|dept)|police|trai\b|telecom|supreme court"
    r"|high court|court|rbi\b|reserve bank|fedex|dcp|acp\b|inspector|interpol|magistrate"
    r"|fir (?:is|has|was)",
    r"सीबीआई|पुलिस|कस्टम|नारकोटिक्स|ट्राई|अदालत|कोर्ट|साइबर",
)
THREAT = signs(
    r"digital(?:ly)? arrest|arrest|warrant|giraftar|money laundering|illegal|drugs|mdma"
    r"|fir (?:has|is|against|against)|(?:case|complaint)s? (?:has been |is |was )?"
    r"(?:registered|filed|booked)|linked with|fake passports?|\d+ passports?|hawala",
    r"गिरफ्तार|डिजिटल अरेस्ट|वारंट|एफआईआर|मनी लॉन्ड्रिंग|ड्रग्स|केस दर्ज|मुकदमा",
)
ARREST = signs(r"digital(?:ly)? arrest|arrest warrant", r"डिजिटल अरेस्ट")
DEMAND = signs(
    r"video ?call|skype|zoom|on camera|whats ?app|press \d|dial \d|transfer|deposit|refundable"
    r"|safe account|verif|(?:do not|don'?t) (?:tell|inform|disconnect|cut)|stay on"
    r"|speak (?:to|with)|pay\b",
    r"वीडियो कॉल|ट्रांसफर|पैसे|किसी को न|\d दबा|बात करने",
)
YOU = signs(r"you|ur\b|aap|tumhar|tumhe", r"आप|तुम्ह")
PRESS = signs(r"press \d|dial \d(?!\d)", r"\d दबा")
LINE = signs(
    r"mobile|sim\b|phone number|(?:your|all) (?:\w+ )?numbers?|telecom|trai\b",
    r"मोबाइल|सिम|नंबर",
)
BLOCK = signs(
    r"block|suspend|deactivat|clos(?:ed|ing|e)\b|expir|freez|frozen|on hold|disconnect"
    r"|restrict|blacklist|band (?:ho|kar)|lose access",
    r"बंद|ब्लॉक|सस्पेंड|समाप्त|रोक",
)
KYC = signs(r"(?:e-?|re-?|video )?kyc", r"केवाईसी")
KYC_DUE = signs(
    r"pending|not done|incomplete|update|updation|complete|verify|expir|last date",
    r"अपडेट|अधूर",
)
ACCOUNT = signs(
    r"(?:e-?|re-?)?kyc|sim (?:card|will|is)|your (?:\w+ ){0,2}account|bank account|khata"
    r"|a/?c\b|net ?banking|yono|(?:debit|credit|atm|pan) ?card|fastag|wallet|aadha?ar",
    r"केवाईसी|खाता|सिम|एटीएम|नेट ?बैंकिंग|पैन|आधार",
)
TASK = signs(
    r"like(?:ing)? (?:and subscribe )?(?:the |our )?(?:youtube|videos?|insta|reels?)"
    r"|youtube videos?|(?:google|hotel|restaurant|map|movie|product)s? (?:maps? )?"
    r"(?:reviews?|ratings?)|(?:simple|easy|daily|online|prepaid) tasks?"
    r"|per (?:like|task|review)|captcha|rate (?:the )?(?:hotels?|movies?|products?)",
    r"वीडियो लाइक|टास्क|रिव्यू",
)
REMOTE_JOB = signs(
    r"work from home|wfh|online (?:job|work|earning)|ghar (?:se|baithe|bethe)|copy ?paste"
    r"|data entry|typing (?:job|work)",
    r"घर बैठे|ऑनलाइन (?:काम|जॉब)",
)
JOB = signs(
    r"work from home|wfh|part[ -]?time|online (?:job|work|earning)|ghar (?:se|baithe|bethe)"
    r"|data entry|typing (?:job|work)|housewi|job offer|earn from home",
    r"घर बैठे|पार्ट ?टाइम|ऑनलाइन (?:काम|जॉब)",
)
DAILY_PAY = re.compile(
    signs(
        r"(?:per|a|every|each) ?(?:day|hour|task|review|like)\b|daily|roz",
        r"रोज|प्रतिदिन|हर दिन",
    ).pattern
    + r"|/ ?(?:day|hr|hour)\b"
)
EARN = signs(
    r"earn|income|salary|payout|get paid|make (?:rs|₹|money)|kama(?:o|y|n|i|e|ate|kar)",
    r"कमा|आमदनी",
)
HIRING = signs(
    r"offer letter|job(?! ?-?oriented)|joining|hiring|hr\b|employ|recruit|vacanc|salary"
    r"|from home|earn (?:rs|₹|\d)",
    r"नौकरी|जॉब|भर्ती",
)
JOB_FEE = signs(
    r"(?:security|refundable|registration|training|processing|joining|verification|laptop"
    r"|uniform) (?:\w+ )?(?:deposit|fees?\b|charges?\b|amount)"
    r"|registration (?:is |only |rs\.? ?|₹ ?)*\d{3,}"
    r"|pay (?:rs\.? ?|₹ ?)?[\d,]{3,}[^.\n]{0,25}(?:uniform|medical|training|laptop|id card"
    r"|gate ?pass|document|interview|registration|security)",
    r"(?:सिक्योरिटी|रजिस्ट्रेशन|जॉइनिंग) (?:डिपॉजिट|फीस|शुल्क)",
)
NEW_NUMBER = signs(
    r"new (?:phone |mobile |whatsapp )?(?:number|no\b)|naya number|friend'?s? (?:phone|number)"
    r"|friends phone|(?:phone|mobile) (?:is |got |has |was )*(?:broke|lost|damag|stolen|kho|toot"
    r"|gir|kharab|chori)|(?:dropped|lost|broke) my phone",
    r"नया नंबर|फोन (?:खो|टूट|खराब|गिर|चोरी)",
)
EMERGENCY = signs(
    r"accident|hospital|emergency|police station|in jail|admitted|admit (?:hu|ho|hai|kiya)",
    r"एक्सीडेंट|दुर्घटना|अस्पताल|हॉस्पिटल",
)
RECEIVE = signs(
    r"receive|refund|cashback|credited|claim|reward|prize|to get|get the money|milega|milenge"
    r"|paane|prapt",
    r"प्राप्त|पाने|मिलेगा|मिलेंगे|रिफंड|कैशबैक|इनाम",
)
CASH = r"(?:rs\b|₹|inr|money|payment|refund|amount|cash\b|paise|paisa)"
SCAN_TO_RECEIVE = re.compile(
    rf"(?:scan|accept|approve)(?:(?!pay\b)[^.\n]){{0,45}}(?:receive|get|claim|collect)[^.\n]{{0,20}}{CASH}"
    rf"|(?:receive|get|claim|refund)[^.\n]{{0,25}}{CASH}[^.\n]{{0,45}}(?:scan|collect request)"
    rf"|scan[^.\n]{{0,30}}{CASH}[^.\n]{{0,20}}(?:come|credit|aa ?ja|mil)"
    rf"|{CASH}[^.\n]{{0,45}}(?:approve|accept) (?:the |a |this )?(?:collect )?request"
)
PARCEL = signs(
    r"parcel|package|courier|shipment|consignment|india ?post|blue ?dart|delivery",
    r"पार्सल|पैकेज|कूरियर|डिलीवरी|इंडिया पोस्ट|डाक",
)
PARCEL_PROBLEM = signs(
    r"(?:incomplete|incorrect|wrong|invalid|missing) (?:delivery )?(?:address|house|info|details)"
    r"|address (?:is |was )?(?:incomplete|incorrect|wrong|invalid|missing)"
    r"|(?:could ?n[o']t|cannot|can'?t|unable to|failed to) (?:be )?deliver|unable to due"
    r"|delivery (?:failed|attempt)|held|stuck|on hold|detained|customs"
    r"|will be returned|tried to deliver|reschedule|pata (?:galat|adhura)",
    r"पता (?:गलत|अधूरा)|अधूरा पता|कस्टम",
)
LOTTERY = signs(
    r"kbc|kaun banega|lott?ery|lucky (?:draw|winner|customer|number)|jackpot",
    r"लॉटरी|केबीसी|लकी ड्रॉ",
)
YOU_WON = signs(
    r"won\b|winner|selected|congrat|badhai|jeet|you got|claim",
    r"बधाई|जीत|विजेता|इनाम",
)
POINTS = signs(r"reward|(?:\w+ )?points?\b", r"रिवॉर्ड|पॉइंट")
POINTS_GO = signs(r"expir|redeem|lapse|claim", r"एक्सपायर|समाप्त|रिडीम")
BANKING = signs(
    r"sbi|hdfc|icici|axis|kotak|pnb|canara|yono|bank|net ?banking|(?:credit|debit) card",
    r"बैंक|एसबीआई",
)
TAX = signs(r"income ?tax|itr\b|tax refund", r"आयकर|इनकम टैक्स")
REFUND = signs(r"refund", r"रिफंड")
SCHEME = signs(
    r"pm[ -]?(?:kisan|awas|free|modi|yojana|vishwakarma|surya|mudra|svanidhi|scheme)"
    r"|pradhan ?mantri|yojana|sarkar|government|govt|modi|ministry",
    r"योजना|सरकार|मोदी|प्रधानमंत्री",
)
FREE = signs(
    r"free|muft|apply|claim|register|is giving|benefit", r"मुफ्त|फ्री|आवेदन|निःशुल्क"
)
FREE_GIFT = signs(
    r"free (?:\d+ \w+ )?(?:recharge|laptop|mobile|phone|data|tablet|scooty|silai|sewing)",
    r"(?:मुफ्त|फ्री) (?:रिचार्ज|लैपटॉप|मोबाइल|सिलाई|स्कूटी)",
)
FAMILY = signs(
    r"(?:your|aapk[aie]|tumhar[aie]) (?:son|daughter|husband|wife|brother|father|child|beta|beti"
    r"|bhai|pati)",
    r"(?:आपक|तुम्हार)[ाीे] (?:बेट|पति|भाई|बच्च)",
)
CUSTODY = signs(
    r"custody|arrest|police station|police case|in jail|thane\b|hirasat",
    r"हिरासत|गिरफ्तार|थाने|जेल",
)
PROMISED = signs(
    r"(?:bonus|gift|prize|reward|fund|loan|claim)\b[^.\n]{0,45}"
    r"(?:ready|approved|sanctioned|credit|release)"
    r"|to (?:release|claim|get|receive) (?:the |your )?"
    r"(?:money|amount|car|prize|gift|bonus|reward|fund|loan)"
    r"|will give you|you (?:have |'?ve )?won|dealership|franchise"
    r"|i (?:have |am )?(?:sent|sending) (?:you )?(?:a |the )?(?:gift|parcel|box)",
    r"इनाम|बोनस|(?:पॉलिसी|लोन) का पैसा",
)
PAY_FIRST = signs(
    r"(?:pay|deposit|send)[^.\n]{0,25}"
    r"(?:gst|tax\b|charges?|clearance|registration|token|duty|fees?\b|insurance|first\b)"
    r"|(?:clearance|rto|release|token|gst|file) (?:charges?|fees?|amount)"
    r"|customs[^.\n]{0,40}(?:payment|pay\b|fees?\b|charges?)",
    r"(?:शुल्क|फीस|जीएसटी|चार्ज|टैक्स)[^.\n]{0,30}(?:जमा|भेज|दें)",
)
FOREIGN_FORTUNE = signs(
    r"million (?:us |american )?dollars?|dollars? (?:million|billion)|inheritance|next of kin"
    r"|(?:gold|trunk|consignment) box|box (?:of|with) (?:gold|money|\d)"
)
NEEDS_HELP = signs(r"help|receive|partner|trust|share|claim")
EXAM_PAPER = signs(
    r"(?:neet|jee|ssc|upsc|[bmr]psc|uppsc|tnpsc|kpsc|board|exam|question) (?:\w+ ){0,3}papers?"
)
LEAKED = signs(r"before (?:the )?exam|leak|same questions|100 ?%|guarant")
BIG_WIN = signs(
    r"(?:you|your (?:\w+ )?number) (?:has |have )?won[^.\n]{0,25}(?:lakh|crore|\d{5,})"
)
ABSENT_OWNER = signs(
    r"i am (?:abroad|out of (?:india|country|station))|key[^.\n]{0,25}(?:courier|after (?:the )?pay)"
)
HOME = signs(r"rent|flat|[1-4] ?bhk|house|room\b|pg\b")
CRYPTO = signs(r"usdt|crypto|bitcoin|btc\b")
DEAL = signs(r"rate|send first|get money|deposit|withdraw|buy|sell|exchange")
HELPLINE = re.compile(
    rf"(?:helpline|customer (?:care|support|service)|toll ?free)[^\d]{{0,40}}{MOBILE}"
)
NO_TEST = signs(
    r"(?:licen[cs]e|passport|certificate|degree|marks ?card|visa)[^.\n]{0,30}"
    r"(?:without|no) (?:any )?(?:test|exam|attend|document|interview)"
)
OLD_COIN = signs(
    r"old (?:\w+ ){0,2}(?:coins?|(?:rupee|rs|₹|currency|indian) ?(?:\w+ )?notes?)\b"
    r"|purana (?:\w+ )?(?:sikka|note)",
    r"पुराना (?:सिक्का|नोट)",
)
BIG_MONEY = signs(
    r"\d+ ?(?:lakh|crore|lac)|lakhs?\b|crores?\b|registration", r"लाख|करोड़"
)
TOWER = signs(r"(?:mobile|[45]g|jio|airtel) tower", r"मोबाइल टावर|टावर")
TOWER_OFFER = signs(
    r"install|advance|registration|(?:on|for) your (?:land|roof|terrace|plot)",
    r"लगवा|जमीन|छत",
)
STRANGER = signs(
    r"wrong number|you seem (?:nice|kind)|let'?s be friends|by mistake i (?:added|saved)"
    r"|i (?:found|got|saved) your number|what do you do\b"
)
TRADING = signs(
    r"i (?:trade|invest)|crypto|bitcoin|forex|gold trad|(?:can|will) teach you"
    r"|(?:stock|share|gold) (?:invest|trad|market)"
)
LOGIN_HERE = signs(
    r"(?:log ?in|sign ?in)[^.\n]{0,30}(?:here|password|with your)"
    r"|(?:confirm|verify)[^.\n]{0,20}(?:password|account|identity|number|card|bank)"
    r"|update (?:your )?(?:card|payment|billing)|payment (?:was |has )?(?:declined|failed)"
    r"|scratch card|unusual (?:login|activity|sign)"
)
PAGE_STRIKE = signs(
    r"copyright (?:strike|violation|infring|claim|issue|complaint)|community (?:standard|guideline)"
    r"|(?:page|account|video|channel|post)[^.\n]{0,40}(?:violat|copyright|will be (?:deleted|removed))"
    r"|verified badge|blue tick"
)
APPEAL = signs(r"appeal|verify|confirm|log ?in|click|review|fill")
SURE_PROFIT = signs(
    r"(?:profit|returns?|income)[^.\n]{0,15}(?:guarant|assured)"
    r"|(?:guarant\w+|assured|sure ?shot|risk[ -]?free|100 ?%)[^.\n]{0,25}"
    r"(?:profit|return|income|gain|stocks?|calls?)|(?:double|triple|[2-9]x|10x) (?:your |ur )?"
    r"(?:money|investment|paisa|paise|amount|capital)|(?:paisa|paise|money) double"
    r"|made \d+ ?%|\d{1,3} ?% (?:daily|weekly|per (?:day|week)|this (?:week|month))|daily (?:profit|returns?)"
    r"|(?:stock|share|trading|intraday|option)s? (?:market )?(?:tips|calls)"
    r"|(?:deposit|invest|pay|send) (?:rs\.? ?|₹ ?)?[\d,]{3,}[^.\n]{0,20}"
    r"(?:get|withdraw|receive|earn) (?:rs\.? ?|₹ ?)?[\d,]{3,}"
    r"|(?:upper circuit|multibagger)|ipo[^.\n]{0,20}(?:sure|guarant|allotment)",
    r"पैसा (?:डबल|दोगुना)|गारंटी|दोगुना",
)
JOIN = signs(r"join|vip|add me|invest|channel|group", r"जुड़ें|जॉइन|ग्रुप|निवेश")
LOAN = signs(r"loan", r"लोन|ऋण")
EASY_LOAN = signs(
    r"(?:is|been|are) (?:chosen|selected|approved|eligible)|instant|without (?:any )?(?:document|cibil|guarant)|no (?:document|cibil|guarant|income)"
    r"|low cibil|in \d+ ?min|processing fee|bina",
    r"बिना|मिनट|तुरंत",
)
CODE = signs(r"(?:\d|four|six)[- ]?digit|verification code|code|otp", r"ओटीपी|कोड")
MISTAKE = signs(
    r"by mistake|mistaken|accidental|wrongly|galti se|locked out|you'?ll get a code"
    r"|you will (?:get|receive) (?:a|an) (?:code|otp)|logged in (?:on|from)"
    r"|another (?:phone|device)|(?:whatsapp|telegram|instagram|google) (?:team|support)",
    r"गलती से",
)
PASS_ON = signs(r"send|forward|share|tell|give|read|bhej|bata", r"भेज|बता")
KEEP_SECRET = signs(
    r"(?:do not|don'?t|never|na|mat|nahi) (?:\w+ ){0,2}(?:share|send|tell|forward|give|bata|bhej|kar)",
    r"(?:न|ना|मत) (?:बता|भेज)",
)
GIVE_BACK = signs(r"return|send (?:it )?back|refund|wapas|vapas|lauta", r"वापस|लौटा")
WRONG_PAYMENT = signs(r"by mistake|mistakenly|wrongly|galti se", r"गलती से")
FEE = signs(r"pay\b|fee|charge|₹|rs\b", r"शुल्क|भुगतान")
FORWARD_CODE = re.compile(
    r"\*{1,2}(?:21|401|61|62|67|002|004)\*\+?\d{10,13}(?:\*\d+)?#?"
)
SCREEN_APP = signs(
    r"any ?desk|team ?viewer|quick ?support|rust ?desk|air ?droid|ultraviewer|screen ?shar"
)
MONEY_TOPIC = signs(
    r"bank|refund|kyc|customer (?:care|support)|helpline|upi\b|electric|recharge"
    r"|(?:credit|debit) card|payment|loan",
    r"बैंक|रिफंड|केवाईसी|कार्ड",
)
YOUR_VIDEO = signs(
    r"(?:your|ur|tumhar[aie]|teri|tera|aapk[aie])[^.\n]{0,25}(?:video|photo|pic|nude|clip)",
    r"(?:आपक|तुम्हार|तेर)[ाीे][^.\n]{0,25}(?:वीडियो|फोटो)",
)
EXPOSE = signs(
    r"viral|leak|send (?:it |them |this )?to (?:all )?(?:your |ur )?"
    r"(?:contacts?|family|friends|relatives)"
    r"|(?:sab|sabhi|sabko|dosto|family|contacts?)[^.\n]{0,20} bhej"
    r"|contacts? (?:will|would) (?:get|see|receive)|access to your (?:phone|device|camera)",
    r"वायरल|सबको भेज",
)
OR_ELSE = signs(
    r"or (?:i|we|else|all|your)\b|otherwise|else|warna|varna|nahi toh?|if you (?:do not|don'?t)|unless"
    r"|will (?:send|post|upload|leak|share|make)|kar (?:dunga|denge|dungi)",
    r"वरना|नहीं तो|कर (?:दूंगा|देंगे)",
)
NOT_ME = signs(
    r"not (?:done by )?(?:you|u)\b|if (?:this|it) (?:was|is) ?n[o']?t|unauthori|agar aapne nahi"
    r"|to cancel|do not want|cancel here",
    r"आपने नहीं",
)
DEBIT = signs(r"debited|transaction|txn|spent|withdrawn|purchase|order", r"डेबिट|कट गए")
FAKE_NOTICE_APP = signs(
    r"challan|parivahan|mparivahan|rto\b|traffic|vahan|kyc|bank|sbi|hdfc|yono|electric|bijli"
    r"|bill|pm[ -]?kisan|ayushman|aadha?ar|pan\b|invit|wedding|shaadi|shadi|marriage|courier"
    r"|india ?post|gas|loan|customer|reward|support",
    r"चालान|शादी|निमंत्रण|बैंक|बिजली",
)
CHALLAN = signs(r"e-?challan|challan|traffic (?:fine|violation)", r"चालान")
NOTICE_ZIP = re.compile(
    r"(?:rbi|mca|gst|income ?tax|statement(?: of account)?|corporate affairs)[\w .:-]{0,40}"
    r"\.(?:zip|rar|exe|scr|iso|7z)(?![a-z])"
)
GIFT_CARD = signs(
    r"gift ?cards?|google play (?:gift )?(?:cards?|codes?)|amazon (?:vouchers?|gift)|itunes"
)
BUY_NOW = signs(r"buy|purchase|pick up|arrange|get me|need")
BOSS = signs(
    r"urgent|asap|in (?:a |the )?(?:meeting|conference)|can'?t talk|reimburse|confidential"
    r"|client|director|ceo\b|boss"
)
SOLDIER = signs(
    r"army|cisf|bsf|crpf|navy|air ?force|military|fauji|jawan", r"फौजी|सेना|आर्मी"
)
SALE = signs(
    r"olx|rent|buy|sell|bech|sale|bike|scooty|sofa|furniture|flat|fridge",
    r"बेच|खरीद|किराय",
)
PAY_AHEAD = signs(r"advance|deposit|token|pay\b")
MYSELF = signs(r"i am|i'?m|main\b|mai\b|hu\b|hoon|posted|my\b", r"मैं|मेर")
ADVANCE = signs(r"advance|qr|scan|gate ?pass|paytm|gpay|google pay|phonepe|upi")


# What every scam needs, whatever the story: a private way to reach the victim, something
# to do, and a loss to fear or a gain to want. This catches stories without a script.
LOSS = signs(
    r"block|suspend|deactivat|disconnect|terminat|expir|laps(?:e|ing)|seal(?:ed)?\b|seiz"
    r"|freez|frozen|disabled|restrict|stop working|will (?:be )?(?:stop|clos|cancel|delet|remov)"
    r"|lose (?:it|access|your)|cannot (?:vote|use|access)|legal (?:action|notice|case)"
    r"|court case|case (?:will be |is |has been )?(?:filed|registered)|fir\b|arrest|warrant"
    r"|prosecut|raid\b|jail|penalty|hacked|misuse|compromised|unauthori|overdue|shut down"
    r"|(?:final|last) (?:notice|warning|reminder|chance)|urgent|immediately"
    r"|within \d+ ?(?:hr|hour|min|day)|before midnight|by (?:tonight|evening|midnight)"
    r"|not (?:linked|updated|verified)|unusual|suspicious|on hold|reported your"
    r"|band (?:ho|kar)|kat ja|turant|warna|varna|nahi toh?\b|aakhri|antim",
    r"बंद|ब्लॉक|काट|कट जा|तुरंत|अंतिम|आखिरी|वरना|नहीं तो|निलंबित|जुर्माना|कार्रवाई",
)
GAIN = signs(
    r"won\b|winner|congratulations|(?:are|been|is) (?:selected|chosen)|lucky|prize|jackpot"
    r"|bonus|cashback|subsid|matured|sanctioned|pre-?approved|loan|profit|returns\b|earn|income"
    r"|commission|withdraw|double|lakhs?\b|crores?\b|million|eligible|refund|reward|overpaid"
    r"|scratch card|is giving|(?:have |will )(?:received?|get) (?:rs|₹)|at (?:only|just) (?:rs|₹)"
    r"|mahine ke|roz ke|kama(?:o|y|n|i|e)|inaam|increase",
    r"इनाम|कमा|जीत|लोन|लाभ|सब्सिडी|बोनस|लाख|करोड़|रिफंड|पैसा आ",
)
PERK = signs(
    r"free\b|gift|offer\b|\d+ ?% (?:off|discount)|new features|premium|upgrade|muft",
    r"मुफ्त|फ्री|ऑफर",
)
TO_DO = signs(
    r"pay\b|paying|deposit|fees?\b|transfer|scan|bhejo|bhej do|jama|click|tap\b"
    r"|link (?:now|your|it|bank|kar)|log ?in|sign ?in|verify|confirm|update\b|install|download"
    r"|join|reply|fill|register|appeal|activate|upgrade|redeem|convert|renew|claim|share"
    r"|submit|talk to|speak (?:to|with)|press \d|apply|play\b|withdraw|order now|book now"
    r"|reschedule|cancel (?:here|it)|settle|restore|add (?:me|my)|send (?:photo|your|me|rs|₹|\d)"
    r"|give your|bata(?:o|iye|ye|de)|baat kar|call kar|sampark",
    r"बात करें|संपर्क|सम्पर्क|कॉल करें|जमा|भेज|भुगतान|क्लिक|डाउनलोड|आवेदन|जुड़|अपडेट|बताएं|दबाएं",
)
# A notice for a match or a class asks for a fee and offers a prize too.
EVENT = signs(
    r"tournament|hackathon|competition|marathon|workshop|exhibition|tuition|coaching"
    r"|(?:cricket|football|kabaddi|chess|dance|quiz) (?:match|league|cup)"
)
PRIVATE_CALL = signs(r"skype|video ?call|scan (?:this|the|qr|my)", r"वीडियो कॉल")


def has_strange_link(links, own_site):
    # a link that is not to an official, popular or college site, or the sender's own
    return any(
        not is_official(host)
        and host not in CHAT_SITES
        and site_name(host) not in KNOWN_SITES
        and not host.endswith(COLLEGE_ENDINGS)
        and site_name(host) != own_site
        for _, href in links
        if (host := link_host(href))
    )


def scam_scripts(low, links, own_site):
    """Yield (points, reason) for each scam script the text follows.

    own_site is the sender's own domain in an email.
    """
    hosts = [host for _, href in links if (host := link_host(href))]
    strange_link = has_strange_link(links, own_site)
    chat = bool(CHAT.search(low)) or any(host in CHAT_SITES for host in hosts)
    call = bool(CALL_MOBILE.search(low))
    number = bool(ANY_MOBILE.search(low)) and not SMS_TO_MOBILE.search(low)
    apk = bool(APK_FILE.search(low) or GET_APK.search(low))
    # Ways to reach the victim outside the real company.
    route = strange_link or call or apk

    def has(*needed):
        return all(sign.search(low) for sign in needed)

    if has(POWER, CUT, BILLING) and (route or has(GET_APP)):
        yield ALWAYS, (
            "Matches the electricity cut-off scam. Power and gas companies do not ask you "
            "to call a mobile number or install an app."
        )
    if has(DEMAND, YOU) and (has(OFFICIALS, THREAT) or has(ARREST)):
        yield ALWAYS, (
            "Matches the digital arrest scam. Police, CBI and courts never arrest people or "
            "take money on a call."
        )
    elif has(LINE, BLOCK, PRESS):
        yield ALWAYS, (
            "Matches the number disconnection scam. TRAI and telecom companies do not call "
            "or message to block your number."
        )
    if route and (has(ACCOUNT, BLOCK) or has(KYC, KYC_DUE)):
        yield ALWAYS, (
            "Matches the KYC or blocked account scam. Use the company's own app or visit the "
            "branch."
        )
    if has(TASK) and (has(EARN) or has(DAILY_PAY)):
        yield ALWAYS, (
            "Matches the online task job scam. They pay a little first, then ask for "
            "deposits."
        )
    elif (has(EARN, DAILY_PAY) and (chat or has(JOB))) or (
        has(REMOTE_JOB, MONEY) and (chat or number)
    ):
        yield OFTEN, (
            "Offers easy daily income from an unknown sender. This is how job scams start."
        )
    if has(HIRING, JOB_FEE) and (strange_link or not hosts):
        yield ALWAYS, (
            "Asks for money to get a job. Real employers never take a deposit or fee."
        )
    if has(FAMILY, CUSTODY, SEND, MONEY):
        yield ALWAYS, (
            "Matches the fake police custody scam. Call your family member before you do "
            "anything."
        )
    elif has(NEW_NUMBER, SEND, MONEY):
        yield ALWAYS, (
            "Matches the new number scam. Call the person on their old number before you "
            "send money."
        )
    elif has(EMERGENCY, SEND, MONEY):
        yield OFTEN, (
            "Asks for money in an emergency. Call the person on a number you already know "
            "first."
        )
    pin = requested_secrets(low) & {"upi pin", "pin", "atm pin", "mpin"}
    if (pin and has(RECEIVE)) or SCAN_TO_RECEIVE.search(low):
        yield ALWAYS, (
            "Matches the UPI refund scam. You never enter a PIN, scan a code or approve a "
            "request to receive money."
        )
    if has(PARCEL, PARCEL_PROBLEM) and strange_link:
        yield ALWAYS if "india post" in low or has(FEE) else OFTEN, (
            "Matches the parcel address scam. Open the courier's own site and enter the "
            "tracking number yourself."
        )
    if has(PROMISED, PAY_FIRST):
        yield ALWAYS, (
            "Asks you to pay first to get money, a gift or a prize. Once you pay, they ask "
            "for more."
        )
    if has(FOREIGN_FORTUNE, NEEDS_HELP):
        yield ALWAYS, (
            "Matches the foreign fortune scam. The box or money does not exist and the fees "
            "never end."
        )
    if has(EXAM_PAPER, LEAKED) and (chat or number):
        yield ALWAYS, (
            "Matches the leaked exam paper scam. They take the money and the paper is fake."
        )
    if has(NO_TEST) and (chat or number):
        yield OFTEN, (
            "Offers an official document without the normal process. These are fake or a "
            "trap for your ID papers."
        )
    if has(OLD_COIN, BIG_MONEY):
        yield ALWAYS, (
            "Matches the old coin scam. RBI does not buy old coins or notes for a high price."
        )
    if has(TOWER, TOWER_OFFER, MONEY):
        yield ALWAYS, (
            "Matches the mobile tower scam. Telecom companies do not ask for a fee to put up "
            "a tower."
        )
    if has(STRANGER, TRADING):
        yield OFTEN, (
            "A friendly stranger who talks about trading is how investment scams start."
        )
    if strange_link and has(PAGE_STRIKE, APPEAL):
        yield ALWAYS, (
            "Matches the fake copyright or page violation scam. Check notices inside the app."
        )
    elif strange_link and has(LOGIN_HERE):
        yield OFTEN, (
            "Asks you to log in or pay through a link. Open the real app yourself instead."
        )
    if has(ABSENT_OWNER, HOME, PAY_AHEAD):
        yield OFTEN, (
            "Matches the fake rental scam. Never pay before you see the house and meet the "
            "owner."
        )
    if has(CRYPTO, DEAL) and chat:
        yield OFTEN, (
            "Offers a crypto deal on chat. These often end with a frozen bank account or no "
            "money."
        )
    if HELPLINE.search(low) and (has(MONEY_TOPIC) or has(GAIN) or has(LOSS)):
        yield OFTEN, (
            "Gives a mobile number as customer care. Find the number in the company's own app "
            "instead."
        )
    if has(BIG_WIN) or (has(LOTTERY, YOU_WON) and (route or chat or has(MONEY))):
        yield ALWAYS, (
            "Matches the lottery scam. You cannot win a draw you did not enter."
        )
    if has(POINTS, POINTS_GO, BANKING) and route:
        yield ALWAYS, (
            "Matches the reward points scam. Banks do not send apps or links to redeem "
            "points."
        )
    if has(TAX, REFUND) and route:
        yield ALWAYS if strange_link or apk else OFTEN, (
            "Matches the tax refund scam. Check refunds only on incometax.gov.in."
        )
    if strange_link and (has(FREE_GIFT) or has(SCHEME, FREE)):
        yield OFTEN, (
            "Offers a free gift or government scheme on an unofficial site. Government "
            "schemes use gov.in sites."
        )
    if has(SURE_PROFIT) and (chat or route or has(JOIN)):
        yield ALWAYS if chat or call else OFTEN, (
            "Promises sure profit. No real investment can guarantee it."
        )
    if has(LOAN) and (has(PAY_FIRST) or (has(EASY_LOAN) and (route or chat or number))):
        yield ALWAYS if apk or has(PAY_FIRST) else OFTEN, (
            "Matches the instant loan scam. Real lenders do not ask for a fee or an app from "
            "a message."
        )
    if has(CODE, MISTAKE, PASS_ON) and not has(KEEP_SECRET):
        yield ALWAYS, (
            "Matches the account takeover scam. The code opens your own account. Do not send "
            "it to anyone."
        )
    elif has(WRONG_PAYMENT, GIVE_BACK, MONEY):
        yield OFTEN, (
            "Matches the wrong transfer scam. Check your bank balance first and let your bank "
            "reverse it."
        )
    if FORWARD_CODE.search(low):
        yield ALWAYS, (
            "Has a call forwarding code. Dialling it sends your calls and OTP calls to "
            "someone else."
        )
    if has(SCREEN_APP) and (has(MONEY_TOPIC) or has(LOSS)):
        yield ALWAYS, (
            "Asks for a screen sharing app. It lets them see your OTP and control your phone."
        )
    if has(YOUR_VIDEO, EXPOSE, MONEY, OR_ELSE):
        yield ALWAYS, (
            "Matches blackmail. Do not pay. Save the messages and report to 1930 or "
            "cybercrime.gov.in."
        )
    if has(DEBIT, NOT_ME) and (call or strange_link):
        yield ALWAYS, (
            "Matches the fake debit alert. Call the number printed on your card, or a 1800 or "
            "1600 number."
        )
    if apk and has(FAKE_NOTICE_APP):
        yield ALWAYS, (
            "Sends an Android app (APK) as a notice, bill or invitation. Installing it can "
            "give away your phone and bank account."
        )
    elif APK_FILE.search(low) and not has_apk_link(low):  # a link is scored already
        yield OFTEN, "Sends an app file (APK). Install apps only from the Play Store."
    elif has(CHALLAN) and route:
        yield OFTEN, "Check traffic challans only on echallan.parivahan.gov.in."
    if NOTICE_ZIP.search(low):
        yield ALWAYS, (
            "Sends an official notice as a ZIP or program file. RBI and government offices do "
            "not do this."
        )
    if has(GIFT_CARD, BUY_NOW, BOSS):
        yield ALWAYS, (
            "Matches the fake boss scam. Call the person before you buy gift cards."
        )
    if has(SOLDIER, SALE, ADVANCE, MYSELF):
        yield ALWAYS, (
            "Matches the fake army buyer or seller scam. Never pay or scan a code before you "
            "meet."
        )


def pushes_to_act(low, links, own_site):
    def has(sign):
        return bool(sign.search(low))

    if not has(TO_DO):
        return False
    strange_link = has_strange_link(links, own_site)
    file = has(APK_FILE)
    if (strange_link or file) and has(PERK):
        return True
    chat = has(CHAT) or any(link_host(href) in CHAT_SITES for _, href in links)
    number = has(ANY_MOBILE) and not has(SMS_TO_MOBILE)
    if has(EVENT) and not strange_link:
        return False
    private = strange_link or file or chat or number or has(PRIVATE_CALL)
    return private and (has(LOSS) or has(GAIN))


def add_scam_scripts(result, text, links, risky_link, own_site="", known_sender=False):
    low = " ".join(text.lower().split())
    # News, police and bank warnings use the same words to teach people. A real warning
    # does not come with a risky link, an app file or a mobile number to call.
    if WARNING.search(low) and not (
        risky_link or APK_FILE.search(low) or CALL_MOBILE.search(low)
    ):
        return
    found = sorted(scam_scripts(low, links, own_site), key=lambda item: -item[0])
    # Company emails use many outside links, so only a risky one counts there.
    watched = links if risky_link or not own_site else []
    if not found and not known_sender and pushes_to_act(low, watched, own_site):
        found = [
            (
                # A risky link has already added its own points.
                10 if risky_link else SOMETIMES,
                (
                    "Uses a private number, chat or unknown link with a threat or an offer to "
                    "make you act. Check with the company yourself."
                ),
            )
        ]
    if found:
        # The strongest story counts in full and each further one adds a little. The name
        # of the scam is the most useful reason, so it comes first.
        result["score"] += found[0][0] + 10 * (len(found) - 1)
        result["reasons"][:0] = [reason for _, reason in found]
