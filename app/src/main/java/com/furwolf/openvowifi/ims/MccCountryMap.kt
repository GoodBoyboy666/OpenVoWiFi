package com.furwolf.openvowifi.ims

object MccCountryMap {
    private val isoByMcc = mapOf(
        "202" to "GR", "204" to "NL", "206" to "BE", "208" to "FR", "212" to "MC", "213" to "AD",
        "214" to "ES", "216" to "HU", "218" to "BA", "219" to "HR", "220" to "RS", "222" to "IT",
        "225" to "VA", "226" to "RO", "228" to "CH", "230" to "CZ", "231" to "SK", "232" to "AT",
        "234" to "GB", "235" to "GB", "238" to "DK", "240" to "SE", "242" to "NO", "244" to "FI",
        "246" to "LT", "247" to "LV", "248" to "EE", "250" to "RU", "255" to "UA", "257" to "BY",
        "259" to "MD", "260" to "PL", "262" to "DE", "266" to "GI", "268" to "PT", "270" to "LU",
        "272" to "IE", "274" to "IS", "276" to "AL", "278" to "MT", "280" to "CY", "282" to "GE",
        "283" to "AM", "284" to "BG", "286" to "TR", "288" to "FO", "290" to "GL", "292" to "SM",
        "293" to "SI", "294" to "MK", "295" to "LI", "297" to "ME",

        "302" to "CA", "308" to "PM", "310" to "US", "311" to "US", "312" to "US", "313" to "US",
        "314" to "US", "315" to "US", "316" to "US", "330" to "PR", "332" to "VI", "334" to "MX",
        "338" to "JM", "340" to "GP", "342" to "BB", "344" to "AG", "346" to "KY", "348" to "VG",
        "350" to "BM", "352" to "GD", "354" to "MS", "356" to "KN", "358" to "LC", "360" to "VC",
        "362" to "CW", "363" to "AW", "364" to "BS", "365" to "AI", "366" to "DM", "368" to "CU",
        "370" to "DO", "372" to "HT", "374" to "TT", "376" to "TC",

        "400" to "AZ", "401" to "KZ", "402" to "BT", "404" to "IN", "405" to "IN", "406" to "IN",
        "410" to "PK", "412" to "AF", "413" to "LK", "414" to "MM", "415" to "LB", "416" to "JO",
        "417" to "SY", "418" to "IQ", "419" to "KW", "420" to "SA", "421" to "YE", "422" to "OM",
        "423" to "PS", "424" to "AE", "425" to "IL", "426" to "BH", "427" to "QA", "428" to "MN",
        "429" to "NP", "430" to "AE", "431" to "AE", "432" to "IR", "434" to "UZ", "436" to "TJ",
        "437" to "KG", "438" to "TM", "440" to "JP", "441" to "JP", "450" to "KR", "452" to "VN",
        "454" to "HK", "455" to "MO", "456" to "KH", "457" to "LA", "460" to "CN", "461" to "CN",
        "466" to "TW", "467" to "KP", "470" to "BD", "472" to "MV",

        "502" to "MY", "505" to "AU", "510" to "ID", "514" to "TL", "515" to "PH", "520" to "TH",
        "525" to "SG", "528" to "BN", "530" to "NZ", "536" to "NR", "537" to "PG", "539" to "TO",
        "540" to "SB", "541" to "VU", "542" to "FJ", "543" to "WF", "544" to "AS", "545" to "KI",
        "546" to "NC", "547" to "PF", "548" to "CK", "549" to "WS", "550" to "FM", "551" to "MH",
        "552" to "PW", "553" to "TV", "554" to "TK", "555" to "NU",

        "602" to "EG", "603" to "DZ", "604" to "MA", "605" to "TN", "606" to "LY", "607" to "GM",
        "608" to "SN", "609" to "MR", "610" to "ML", "611" to "GN", "612" to "CI", "613" to "BF",
        "614" to "NE", "615" to "TG", "616" to "BJ", "617" to "MU", "618" to "LR", "619" to "SL",
        "620" to "GH", "621" to "NG", "622" to "TD", "623" to "CF", "624" to "CM", "625" to "CV",
        "626" to "ST", "627" to "GQ", "628" to "GA", "629" to "CG", "630" to "CD", "631" to "AO",
        "632" to "GW", "633" to "SC", "634" to "SD", "635" to "RW", "636" to "ET", "637" to "SO",
        "638" to "DJ", "639" to "KE", "640" to "TZ", "641" to "UG", "642" to "BI", "643" to "MZ",
        "645" to "ZM", "646" to "MG", "647" to "RE", "648" to "ZW", "649" to "NA", "650" to "MW",
        "651" to "LS", "652" to "BW", "653" to "SZ", "654" to "KM", "655" to "ZA", "657" to "ER",
        "658" to "SH", "659" to "SS",

        "702" to "BZ", "704" to "GT", "706" to "SV", "708" to "HN", "710" to "NI", "712" to "CR",
        "714" to "PA", "716" to "PE", "722" to "AR", "724" to "BR", "730" to "CL", "732" to "CO",
        "734" to "VE", "736" to "BO", "738" to "GY", "740" to "EC", "742" to "GF", "744" to "PY",
        "746" to "SR", "748" to "UY", "750" to "FK"
    )

    fun resolveIsoCountry(mcc: String?): String? = isoByMcc[mcc?.trim()]
}
