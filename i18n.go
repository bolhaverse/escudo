package main

import (
	"net/http"
	"strings"
)

const langCookie = "escudo-lang"

// translations holds every text the pages show, in pt and en. A key missing in one
// language fails TestTextsInBothLanguages.
var translations = map[string]map[string]string{
	"pt": {
		"title":       "escudo da bolha",
		"lede":        "Antes de chegar ao bolha.us, ao bolha.forum, ao jornalismo.social e aos outros serviços da bolha, cada acesso passa por um firewall de aplicação (WAF). Aqui está o que ele barrou no período escolhido. Os números são atualizados de hora em hora.",
		"notes":       "Novidades",
		"notes_lede":  "O que mudou em cada versão.",
		"home":        "Início",
		"source":      "código",
		"kicker":      "bolha.io · escudo",
		"hero_a":      "O que o escudo da bolha",
		"hero_b":      "barrou",
		"part_of":     "parte da",
		"part_of_gcn": "parte do",
		"error_title": "Algo deu errado",
		"error_404":   "Página não encontrada.",
		"error_500":   "Erro interno. Tente de novo em instantes.",
		"error_other": "Não foi possível atender o pedido.",

		"periods":       "período",
		"p_1h":          "1 hora",
		"p_6h":          "6 horas",
		"p_12h":         "12 horas",
		"p_24h":         "24 horas",
		"p_48h":         "48 horas",
		"p_7d":          "7 dias",
		"partial_hours": "Este período ainda não está completo: só há %d das %d horas dele, então os números estão abaixo do real.",
		"unknown_note":  "Endereços e máquinas distintos são contados só até 24 horas: o mesmo endereço aparece em várias horas, então não dá para somar.",
		"tz":            "horário de Brasília",
		"partial":       "Este período está incompleto: faltaram registros de parte dele, então os números estão abaixo do real.",
		"coverage":      "cobertura",
		"empty":         "A primeira hora ainda não fechou. Volte daqui a pouco.",

		"t_requests":  "acessos aos serviços",
		"t_blocked":   "barrados pelo escudo",
		"t_share":     "dos acessos barrados",
		"t_addresses": "endereços barrados",
		"t_change":    "barrados x período anterior",

		"s_sites":    "Por serviço",
		"c_site":     "Serviço",
		"c_requests": "Acessos",
		"c_blocked":  "Barrados",
		"sites_note": "Cada serviço inclui os seus subdomínios (elk.bolha.us conta em bolha.us).",

		"s_reasons":      "Quem barrou",
		"r_crowdsec":     "CrowdSec",
		"rd_crowdsec":    "Endereços na lista da comunidade CrowdSec ou pegos pela nossa detecção local (raspagem em massa, ferramentas de ataque, caça a arquivos sensíveis).",
		"r_blacklist":    "lista de bloqueio",
		"rd_blacklist":   "Endereços, redes e robôs de ataque conhecidos que o próprio WAF já recusa.",
		"r_dnsbl":        "DNSBL",
		"rd_dnsbl":       "Endereços que aparecem em listas públicas de spam e abuso.",
		"r_badbehavior":  "mau comportamento",
		"rd_badbehavior": "Quem erra endereço demais em pouco tempo, típico de varredura, fica bloqueado por um tempo.",
		"r_modsecurity":  "regras OWASP",
		"rd_modsecurity": "O OWASP Core Rule Set achou assinatura de ataque no pedido (injeção, path traversal e afins).",
		"r_limit":        "limite de ritmo",
		"rd_limit":       "Pedidos rápidos demais, que seguram inundações.",
		"r_other":        "outros",
		"rd_other":       "Outros módulos do WAF.",

		"s_categories": "O que tentaram",
		"k_secrets":    "arquivos secretos",
		"kd_secrets":   "Pedidos por arquivos que guardam senhas e chaves em servidores mal configurados (.env, .git, .aws, dumps de banco). Nada disso existe nos nossos serviços.",
		"k_wordpress":  "WordPress e PHP",
		"kd_wordpress": "Varreduras atrás de falhas de WordPress e de scripts PHP que não usamos.",
		"k_admin":      "painéis de administração",
		"kd_admin":     "Procura por painéis e consoles de administração expostos.",
		"k_api":        "raspagem da API",
		"kd_api":       "Coleta em massa da API pública e das páginas de perfis, hashtags e linhas do tempo.",
		"k_other":      "outros",
		"kd_other":     "Inundações, robôs de ataque e o restante.",

		"s_bots":     "Robôs conhecidos barrados",
		"c_bot":      "Robô",
		"c_refused":  "Pedidos recusados",
		"c_machines": "Máquinas",
		"bots_note":  "Robôs comerciais de coleta de dados que reconhecemos pelo nome, com os pedidos deles que o escudo recusou. Esses pedidos também estão nos números acima.",

		"s_how":     "As camadas do escudo",
		"how_1":     "Lista da comunidade: o CrowdSec é uma rede colaborativa. Quando um servidor no mundo detecta um atacante, os outros ficam sabendo, e milhares de endereços conhecidos são barrados antes de tentar qualquer coisa.",
		"how_2":     "Detecção local: o mesmo CrowdSec lê os nossos acessos e reconhece padrões, como robô percorrendo a API em massa, ferramenta de ataque ou caça a arquivos sensíveis. Quem cai nisso é bloqueado por um tempo.",
		"how_3":     "Leitura de cada pedido: o OWASP Core Rule Set examina o conteúdo de cada requisição atrás de assinaturas de ataque.",
		"how_4":     "Limites de ritmo: quem pede páginas rápido demais, ou erra endereço demais em pouco tempo, é freado.",
		"how_5":     "Desafio nas páginas: depois do WAF, o Anubis pede ao navegador uma prova de trabalho antes de abrir as páginas web e recusa robôs de IA conhecidos.",
		"how_after": "O WAF é o BunkerWeb e o desafio é o Anubis, ambos de código aberto. Nenhum dado de quem usa a bolha sai para terceiros: as redes colaborativas recebem só os endereços dos atacantes. Esta página guarda só totais: nenhum endereço, página pedida ou navegador.",

		"s_you":     "O que isso significa para quem usa a bolha",
		"you_1":     "No dia a dia, nada muda: o uso normal pelo navegador ou por aplicativos fica bem abaixo dos limites.",
		"you_2":     "O que é público continua público, mas a coleta em massa por robôs comerciais é barrada quando detectada.",
		"you_3":     "Bloqueio por engano acontece (um aplicativo mal comportado, uma rede compartilhada) e dura pouco. Se persistir, peça ajuda dizendo o serviço e o horário em",
		"help_url":  "https://ajuda.bolha.us",
		"help_name": "ajuda.bolha.us",

		"s_anubis":        "O desafio das páginas (Anubis)",
		"anubis_lede":     "Nas páginas web (não na API nem nos aplicativos), quem passou pelo WAF ainda encontra o Anubis: o navegador resolve um cálculo rápido antes de abrir a página. Para quem usa, leva um instante; para um robô que coleta milhares de páginas, custa caro. Robôs de IA conhecidos e redes de nuvem usadas para raspagem são recusados direto.",
		"a_challenges":    "desafios mostrados",
		"a_passed":        "desafios resolvidos",
		"a_denied":        "recusados pelo Anubis",
		"c_challenges":    "Desafios",
		"c_passed":        "Resolvidos",
		"c_denied":        "Recusados",
		"anubis_note":     "Cada página pedida sem passe válido conta um desafio, então um mesmo robô pode somar muitos. Esses pedidos passaram pelo WAF: estão em acessos aos serviços, mas não em barrados.",
		"ar_ai":           "robôs de IA",
		"ard_ai":          "Coletores e buscadores de empresas de IA que se identificam pelo nome.",
		"ar_cloud":        "redes de nuvem",
		"ard_cloud":       "Faixas de endereços de provedores de nuvem muito usadas para raspagem em massa.",
		"ar_nouseragent":  "sem identificação",
		"ard_nouseragent": "Pedidos sem User-Agent, coisa que nenhum navegador faz.",
		"ar_headless":     "navegadores automatizados",
		"ard_headless":    "Navegadores sem tela controlados por programa.",
		"ar_other":        "outros",
		"ard_other":       "Outras regras da política do Anubis.",
	},
	"en": {
		"title":       "bolha shield",
		"lede":        "Before reaching bolha.us, bolha.forum, jornalismo.social and the other bolha services, every request goes through a web application firewall (WAF). This is what it blocked in the chosen period. The numbers are updated every hour.",
		"notes":       "Release notes",
		"notes_lede":  "What changed in each version.",
		"home":        "Home",
		"source":      "source code",
		"kicker":      "bolha.io · shield",
		"hero_a":      "What the bolha shield",
		"hero_b":      "blocked",
		"part_of":     "part of",
		"part_of_gcn": "part of",
		"error_title": "Something went wrong",
		"error_404":   "Page not found.",
		"error_500":   "Internal error. Try again in a moment.",
		"error_other": "The request could not be served.",

		"periods":       "period",
		"p_1h":          "1 hour",
		"p_6h":          "6 hours",
		"p_12h":         "12 hours",
		"p_24h":         "24 hours",
		"p_48h":         "48 hours",
		"p_7d":          "7 days",
		"partial_hours": "This period is not complete yet: only %d of its %d hours are in, so the numbers are below the real ones.",
		"unknown_note":  "Distinct addresses and machines are counted only up to 24 hours: the same address shows up in many hours, so they cannot be added up.",
		"tz":            "Brasília time",
		"partial":       "This period is incomplete: logs are missing for part of it, so the numbers are below the real ones.",
		"coverage":      "coverage",
		"empty":         "The first hour has not closed yet. Come back in a moment.",

		"t_requests":  "requests to the services",
		"t_blocked":   "blocked by the shield",
		"t_share":     "of requests blocked",
		"t_addresses": "addresses blocked",
		"t_change":    "blocked vs previous period",

		"s_sites":    "By service",
		"c_site":     "Service",
		"c_requests": "Requests",
		"c_blocked":  "Blocked",
		"sites_note": "Each service includes its subdomains (elk.bolha.us counts as bolha.us).",

		"s_reasons":      "Who blocked",
		"r_crowdsec":     "CrowdSec",
		"rd_crowdsec":    "Addresses on the CrowdSec community list or caught by our local detection (bulk scraping, attack tools, hunting for sensitive files).",
		"r_blacklist":    "block list",
		"rd_blacklist":   "Known attack addresses, networks and bots that the WAF itself refuses.",
		"r_dnsbl":        "DNSBL",
		"rd_dnsbl":       "Addresses listed on public spam and abuse lists.",
		"r_badbehavior":  "bad behavior",
		"rd_badbehavior": "Anyone hitting too many wrong addresses in a short time, typical of scans, is blocked for a while.",
		"r_modsecurity":  "OWASP rules",
		"rd_modsecurity": "The OWASP Core Rule Set found an attack signature in the request (injection, path traversal and the like).",
		"r_limit":        "pace limit",
		"rd_limit":       "Requests that came too fast, which holds back floods.",
		"r_other":        "other",
		"rd_other":       "Other WAF modules.",

		"s_categories": "What they tried",
		"k_secrets":    "secret files",
		"kd_secrets":   "Requests for files that hold passwords and keys on badly configured servers (.env, .git, .aws, database dumps). None of these exist on our services.",
		"k_wordpress":  "WordPress and PHP",
		"kd_wordpress": "Scans for WordPress flaws and PHP scripts we don't run.",
		"k_admin":      "admin panels",
		"kd_admin":     "Looking for exposed admin panels and consoles.",
		"k_api":        "API scraping",
		"kd_api":       "Bulk collection from the public API and from profile, hashtag and timeline pages.",
		"k_other":      "other",
		"kd_other":     "Floods, attack bots and the rest.",

		"s_bots":     "Known bots blocked",
		"c_bot":      "Bot",
		"c_refused":  "Requests refused",
		"c_machines": "Machines",
		"bots_note":  "Commercial data-collection bots we recognize by name, with their requests the shield refused. These requests are also in the numbers above.",

		"s_how":     "The layers of the shield",
		"how_1":     "Community list: CrowdSec is a collaborative network. When a server anywhere detects an attacker, the others learn about it, and thousands of known addresses are blocked before they try anything.",
		"how_2":     "Local detection: the same CrowdSec reads our own traffic and recognizes patterns, such as a bot crawling the API in bulk, an attack tool or a hunt for sensitive files. Whoever matches is blocked for a while.",
		"how_3":     "Reading every request: the OWASP Core Rule Set inspects the content of each request for attack signatures.",
		"how_4":     "Pace limits: anyone asking for pages too fast, or hitting too many wrong addresses in a short time, is slowed down.",
		"how_5":     "Page challenge: after the WAF, Anubis asks the browser for a proof of work before web pages open, and refuses known AI bots.",
		"how_after": "The WAF is BunkerWeb and the challenge is Anubis, both open source. No data about bolha users goes to third parties: the collaborative networks only receive attacker addresses. This page keeps only totals: no address, requested page or browser.",

		"s_you":     "What this means for bolha users",
		"you_1":     "Day to day, nothing changes: normal use from a browser or an app stays well below the limits.",
		"you_2":     "What is public stays public, but bulk collection by commercial bots is blocked when detected.",
		"you_3":     "Blocks by mistake happen (a misbehaving app, a shared network) and are short. If one persists, ask for help with the service and the time at",
		"help_url":  "https://help.bolha.us",
		"help_name": "help.bolha.us",

		"s_anubis":        "The page challenge (Anubis)",
		"anubis_lede":     "On web pages (not on the API or in apps), whoever got past the WAF still meets Anubis: the browser solves a quick computation before the page opens. For a person it takes a moment; for a bot collecting thousands of pages it gets expensive. Known AI bots and cloud networks used for scraping are refused outright.",
		"a_challenges":    "challenges shown",
		"a_passed":        "challenges solved",
		"a_denied":        "refused by Anubis",
		"c_challenges":    "Challenges",
		"c_passed":        "Solved",
		"c_denied":        "Refused",
		"anubis_note":     "Every page requested without a valid pass counts as one challenge, so a single bot can add up to many. These requests got past the WAF: they are in requests to the services, not in blocked.",
		"ar_ai":           "AI bots",
		"ard_ai":          "Crawlers and search bots of AI companies that identify themselves by name.",
		"ar_cloud":        "cloud networks",
		"ard_cloud":       "Address ranges of cloud providers often used for bulk scraping.",
		"ar_nouseragent":  "no identification",
		"ard_nouseragent": "Requests without a User-Agent, which no browser sends.",
		"ar_headless":     "automated browsers",
		"ard_headless":    "Headless browsers driven by a program.",
		"ar_other":        "other",
		"ard_other":       "Other rules of the Anubis policy.",
	},
}

// language picks pt or en: ?lang= (remembered in a cookie), then the cookie, then
// the browser's Accept-Language, then ESCUDO_LANG.
func (s *server) language(w http.ResponseWriter, r *http.Request) string {
	if l := r.URL.Query().Get("lang"); translations[l] != nil {
		http.SetCookie(w, &http.Cookie{Name: langCookie, Value: l, Path: "/", MaxAge: 365 * 24 * 3600,
			HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode}) // served over HTTPS behind the proxy
		return l
	}
	if c, err := r.Cookie(langCookie); err == nil && translations[c.Value] != nil {
		return c.Value
	}
	for _, part := range strings.Split(r.Header.Get("Accept-Language"), ",") {
		tag := strings.ToLower(strings.TrimSpace(strings.SplitN(part, ";", 2)[0]))
		if base := strings.SplitN(tag, "-", 2)[0]; translations[base] != nil {
			return base
		}
	}
	return s.cfg.lang
}
