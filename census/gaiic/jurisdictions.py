"""Jurisdiction registry: 193 UN member states, 2 observer states, other territories.

UN membership is encoded explicitly (ISO 3166-1 alpha-3) and checked by count; names
and the remaining ISO territories come from the ``pycountry`` ISO 3166 data.
"""

from __future__ import annotations

UN_MEMBERS = """
AFG ALB DZA AND AGO ATG ARG ARM AUS AUT AZE BHS BHR BGD BRB BLR BEL BLZ BEN BTN BOL BIH
BWA BRA BRN BGR BFA BDI CPV KHM CMR CAN CAF TCD CHL CHN COL COM COG CRI CIV HRV CUB CYP
CZE PRK COD DNK DJI DMA DOM ECU EGY SLV GNQ ERI EST SWZ ETH FJI FIN FRA GAB GMB GEO DEU
GHA GRC GRD GTM GIN GNB GUY HTI HND HUN ISL IND IDN IRN IRQ IRL ISR ITA JAM JPN JOR KAZ
KEN KIR KWT KGZ LAO LVA LBN LSO LBR LBY LIE LTU LUX MDG MWI MYS MDV MLI MLT MHL MRT MUS
MEX FSM MCO MNG MNE MAR MOZ MMR NAM NRU NPL NLD NZL NIC NER NGA MKD NOR OMN PAK PLW PAN
PNG PRY PER PHL POL PRT QAT KOR MDA ROU RUS RWA KNA LCA VCT WSM SMR STP SAU SEN SRB SYC
SLE SGP SVK SVN SLB SOM ZAF SSD ESP LKA SDN SUR SWE CHE SYR TJK THA TLS TGO TON TTO TUN
TUR TKM TUV UGA UKR ARE GBR TZA USA URY UZB VUT VEN VNM YEM ZMB ZWE
""".split()

UN_OBSERVERS = ["VAT", "PSE"]

# Entities without an ISO 3166-1 code that the census tracks separately.
EXTRA = [("XKX", "Kosovo", "territory_or_other")]

# Name variants and demonyms used for text-mention geolocation (lower case).
ALIASES = {
    "USA": ["united states", "u.s.", "us-based", "american"],
    "GBR": ["united kingdom", "uk", "britain", "british", "england", "scotland", "wales"],
    "KOR": ["south korea", "south korean", "republic of korea", "korean financial"],
    "PRK": ["north korea", "north korean", "dprk"],
    "CHN": ["china", "chinese", "prc"],
    "TWN": ["taiwan", "taiwanese"],
    "HKG": ["hong kong"],
    "JPN": ["japan", "japanese"],
    "IND": ["india", "indian"],
    "DEU": ["germany", "german"],
    "FRA": ["france", "french"],
    "RUS": ["russia", "russian"],
    "IRN": ["iran", "iranian"],
    "ISR": ["israel", "israeli"],
    "PSE": ["palestine", "palestinian"],
    "SGP": ["singapore", "singaporean"],
    "MYS": ["malaysia", "malaysian"],
    "AUS": ["australia", "australian"],
    "CAN": ["canada", "canadian"],
    "BRA": ["brazil", "brazilian"],
    "NLD": ["netherlands", "dutch"],
    "ITA": ["italy", "italian"],
    "ESP": ["spain", "spanish"],
    "UKR": ["ukraine", "ukrainian"],
    "NGA": ["nigeria", "nigerian"],
    "GHA": ["ghana", "ghanaian"],
    "ZAF": ["south africa"],
    "KEN": ["kenya", "kenyan"],
    "MEX": ["mexico", "mexican"],
    "VNM": ["vietnam", "viet nam", "vietnamese"],
    "TUR": ["turkey", "türkiye", "turkish"],
    "SAU": ["saudi arabia", "saudi"],
    "ARE": ["united arab emirates", "uae", "emirati"],
}

REGION_HINT = {}  # filled lazily from pycountry where useful


def build_registry():
    """Return list of (code, name, un_status). Raises if counts are wrong."""

    import pycountry

    members = set(UN_MEMBERS)
    if len(UN_MEMBERS) != 193 or len(members) != 193:
        raise ValueError(f"UN member list must have 193 unique codes, has {len(members)}")
    observers = set(UN_OBSERVERS)
    rows = []
    known = {c.alpha_3: c for c in pycountry.countries}
    missing = (members | observers) - set(known)
    if missing:
        raise ValueError(f"codes not in ISO 3166-1: {sorted(missing)}")
    for code, country in sorted(known.items()):
        name = getattr(country, "common_name", None) or country.name
        status = "member" if code in members else "observer" if code in observers else "territory_or_other"
        rows.append((code, name, status))
    rows.extend(EXTRA)
    return rows
