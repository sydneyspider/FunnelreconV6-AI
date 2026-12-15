// Technology, CDN/WAF and high-value-panel signatures. Matching is passive:
// it only inspects responses FunnelRecon already received. Add rules here;
// keep regexes anchored to distinctive markers to limit false positives.
package fingerprint

import "regexp"

// Rule identifies one technology. Any matching header, cookie or body
// pattern is sufficient. Version, when present, is capture group 1.
type Rule struct {
	Name     string
	Category string // cms, framework, server, language, cdn, waf, panel, hosting, js, auth, api
	Headers  map[string]*regexp.Regexp
	Cookies  *regexp.Regexp // matched against cookie NAMES only
	Body     *regexp.Regexp
	// HighValue marks admin/devops/edge surfaces that usually deserve manual review.
	HighValue bool
}

func re(s string) *regexp.Regexp { return regexp.MustCompile(s) }
func h(kv ...string) map[string]*regexp.Regexp {
	m := map[string]*regexp.Regexp{}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i]] = re(kv[i+1])
	}
	return m
}

var Rules = []Rule{
	// Web servers / runtimes
	{Name: "nginx", Category: "server", Headers: h("server", `(?i)nginx(?:/([\d.]+))?`)},
	{Name: "Apache httpd", Category: "server", Headers: h("server", `(?i)apache(?:/([\d.]+))?`)},
	{Name: "Microsoft IIS", Category: "server", Headers: h("server", `(?i)microsoft-iis(?:/([\d.]+))?`)},
	{Name: "LiteSpeed", Category: "server", Headers: h("server", `(?i)litespeed`)},
	{Name: "Caddy", Category: "server", Headers: h("server", `(?i)^caddy`)},
	{Name: "Envoy", Category: "server", Headers: h("server", `(?i)envoy`, "x-envoy-upstream-service-time", `.`)},
	{Name: "OpenResty", Category: "server", Headers: h("server", `(?i)openresty(?:/([\d.]+))?`)},
	{Name: "Gunicorn", Category: "server", Headers: h("server", `(?i)gunicorn(?:/([\d.]+))?`)},
	{Name: "Apache Tomcat", Category: "server", Headers: h("server", `(?i)tomcat`), Body: re(`(?i)Apache Tomcat/([\d.]+)`)},
	{Name: "Jetty", Category: "server", Headers: h("server", `(?i)jetty(?:\(([\d.]+))?`)},
	{Name: "Kestrel", Category: "server", Headers: h("server", `(?i)kestrel`)},
	{Name: "PHP", Category: "language", Headers: h("x-powered-by", `(?i)php(?:/([\d.]+))?`), Cookies: re(`^PHPSESSID$`)},
	{Name: "ASP.NET", Category: "framework", Headers: h("x-aspnet-version", `([\d.]+)`, "x-powered-by", `(?i)asp\.net`), Cookies: re(`^(?:ASP\.NET_SessionId|\.ASPXAUTH|__RequestVerificationToken)$`)},
	{Name: "Java Servlet", Category: "language", Cookies: re(`^JSESSIONID$`)},
	{Name: "Express", Category: "framework", Headers: h("x-powered-by", `(?i)^express`)},
	{Name: "Next.js", Category: "framework", Headers: h("x-powered-by", `(?i)next\.js`, "x-nextjs-cache", `.`), Body: re(`__NEXT_DATA__|/_next/static/`)},
	{Name: "Nuxt", Category: "framework", Body: re(`__NUXT__|/_nuxt/`)},
	{Name: "Laravel", Category: "framework", Cookies: re(`^laravel_session$`)},
	{Name: "Django", Category: "framework", Cookies: re(`^(?:csrftoken|django_language)$`), Body: re(`csrfmiddlewaretoken`)},
	{Name: "Ruby on Rails", Category: "framework", Headers: h("x-runtime", `^[\d.]+$`), Cookies: re(`^_[a-z0-9_]+_session$`), Body: re(`csrf-param" content="authenticity_token`)},
	{Name: "Spring Boot", Category: "framework", Body: re(`Whitelabel Error Page`)},
	{Name: "Flask/Werkzeug", Category: "framework", Headers: h("server", `(?i)werkzeug(?:/([\d.]+))?`)},
	{Name: "React", Category: "js", Body: re(`data-reactroot|react-dom(?:\.production)?(?:\.min)?\.js|__REACT_DEVTOOLS`)},
	{Name: "Angular", Category: "js", Body: re(`ng-version="([\d.]+)"`)},
	{Name: "Vue.js", Category: "js", Body: re(`data-v-[0-9a-f]{8}|vue(?:\.runtime)?(?:\.global)?(?:\.prod)?(?:\.min)?\.js`)},
	{Name: "jQuery", Category: "js", Body: re(`jquery[.-]([\d.]+)(?:\.min)?\.js`)},
	{Name: "Bootstrap", Category: "js", Body: re(`bootstrap(?:\.bundle)?(?:\.min)?\.(?:css|js)`)},
	// CMS / platforms
	{Name: "WordPress", Category: "cms", Body: re(`/wp-content/|/wp-includes/|<meta name="generator" content="WordPress ?([\d.]*)`), Headers: h("link", `wp-json`)},
	{Name: "Drupal", Category: "cms", Headers: h("x-generator", `(?i)drupal ?([\d.]*)`, "x-drupal-cache", `.`), Body: re(`Drupal\.settings|/sites/default/files/`)},
	{Name: "Joomla", Category: "cms", Body: re(`<meta name="generator" content="Joomla`)},
	{Name: "Magento", Category: "cms", Cookies: re(`^(?:frontend|mage-cache-storage)$`), Body: re(`Mage\.Cookies|/static/version\d+/frontend/`)},
	{Name: "Shopify", Category: "hosting", Headers: h("x-shopid", `.`, "x-shopify-stage", `.`), Body: re(`cdn\.shopify\.com`)},
	{Name: "Ghost", Category: "cms", Body: re(`<meta name="generator" content="Ghost ?([\d.]*)`)},
	{Name: "Strapi", Category: "cms", Headers: h("x-powered-by", `(?i)strapi`)},
	{Name: "Wix", Category: "hosting", Headers: h("x-wix-request-id", `.`)},
	{Name: "Squarespace", Category: "hosting", Body: re(`static\.squarespace\.com`)},
	{Name: "Webflow", Category: "hosting", Body: re(`data-wf-site=`)},
	{Name: "HubSpot", Category: "hosting", Headers: h("x-hs-hub-id", `.`)},
	{Name: "Salesforce", Category: "hosting", Body: re(`force\.com|/sfsites/`)},
	// CDN / edge / hosting
	{Name: "Cloudflare", Category: "cdn", Headers: h("cf-ray", `.`, "server", `(?i)^cloudflare`), Cookies: re(`^(?:__cf_bm|__cfruid|cf_clearance)$`)},
	{Name: "Akamai", Category: "cdn", Headers: h("x-akamai-transformed", `.`, "akamai-grn", `.`, "server", `(?i)akamaighost`)},
	{Name: "Fastly", Category: "cdn", Headers: h("x-served-by", `(?i)cache-`, "fastly-debug-digest", `.`, "x-fastly-request-id", `.`)},
	{Name: "Amazon CloudFront", Category: "cdn", Headers: h("x-amz-cf-id", `.`, "via", `(?i)cloudfront`)},
	{Name: "Azure Front Door", Category: "cdn", Headers: h("x-azure-ref", `.`, "x-fd-healthprobe", `.`)},
	{Name: "Google Cloud", Category: "hosting", Headers: h("via", `(?i)\bgoogle\b`, "server", `(?i)^(?:gws|ESF|Google Frontend)`)},
	{Name: "Vercel", Category: "hosting", Headers: h("x-vercel-id", `.`, "server", `(?i)^vercel`)},
	{Name: "Netlify", Category: "hosting", Headers: h("x-nf-request-id", `.`, "server", `(?i)^netlify`)},
	{Name: "Heroku", Category: "hosting", Headers: h("via", `(?i)vegur`)},
	{Name: "GitHub Pages", Category: "hosting", Headers: h("server", `(?i)^github\.com`)},
	{Name: "AWS ELB", Category: "hosting", Cookies: re(`^AWSALB(?:CORS)?$|^AWSELB$`), Headers: h("server", `(?i)^awselb`)},
	{Name: "Amazon S3", Category: "hosting", Headers: h("server", `(?i)^AmazonS3$`, "x-amz-bucket-region", `.`)},
	{Name: "Azure App Service", Category: "hosting", Cookies: re(`^ARRAffinity(?:SameSite)?$`)},
	// WAF
	{Name: "Imperva Incapsula", Category: "waf", Cookies: re(`^(?:incap_ses_|visid_incap_|nlbi_)`), Headers: h("x-iinfo", `.`, "x-cdn", `(?i)incapsula`)},
	{Name: "Sucuri", Category: "waf", Headers: h("x-sucuri-id", `.`, "server", `(?i)sucuri`)},
	{Name: "F5 BIG-IP", Category: "waf", Cookies: re(`^(?:BIGipServer|TS01[0-9a-f]{6}|F5_)`), Headers: h("server", `(?i)big-?ip`)},
	{Name: "Barracuda", Category: "waf", Cookies: re(`^barra_counter_session$`)},
	{Name: "AWS WAF", Category: "waf", Cookies: re(`^aws-waf-token$`)},
	{Name: "Akamai Bot Manager", Category: "waf", Cookies: re(`^(?:_abck|bm_sz|ak_bmsc)$`)},
	{Name: "DataDome", Category: "waf", Cookies: re(`^datadome$`), Headers: h("x-datadome", `.`)},
	{Name: "PerimeterX", Category: "waf", Cookies: re(`^_px\d?$|^_pxhd$`)},
	// API / auth
	{Name: "Kong Gateway", Category: "api", Headers: h("via", `(?i)kong`, "x-kong-proxy-latency", `.`)},
	{Name: "Apigee", Category: "api", Headers: h("x-apigee-proxy", `.`)},
	{Name: "AWS API Gateway", Category: "api", Headers: h("x-amzn-requestid", `.`, "x-amz-apigw-id", `.`)},
	{Name: "Swagger UI", Category: "api", Body: re(`swagger-ui(?:-bundle)?\.js|id="swagger-ui"`), HighValue: true},
	{Name: "GraphQL", Category: "api", Body: re(`graphiql|graphql-playground|__schema`), HighValue: true},
	{Name: "Keycloak", Category: "auth", Body: re(`/auth/realms/|keycloak`), Cookies: re(`^KEYCLOAK_`), HighValue: true},
	{Name: "Okta", Category: "auth", Body: re(`okta-signin-widget|\.okta\.com/`)},
	{Name: "Auth0", Category: "auth", Body: re(`cdn\.auth0\.com`)},
	{Name: "Firebase", Category: "hosting", Body: re(`firebaseio\.com|firebaseapp\.com`)},
	// High-value panels / devops surfaces
	{Name: "Jenkins", Category: "panel", Headers: h("x-jenkins", `([\d.]+)`, "x-hudson", `.`), HighValue: true},
	{Name: "GitLab", Category: "panel", Cookies: re(`^_gitlab_session$`), Body: re(`gon\.gitlab_url|content="GitLab"`), HighValue: true},
	{Name: "Grafana", Category: "panel", Cookies: re(`^grafana_session$`), Body: re(`grafana-app|window\.grafanaBootData`), HighValue: true},
	{Name: "Kibana", Category: "panel", Headers: h("kbn-name", `.`, "kbn-version", `([\d.]+)`), HighValue: true},
	{Name: "Atlassian Confluence", Category: "panel", Headers: h("x-confluence-request-time", `.`), Body: re(`ajs-version-number" content="([\d.]+)|confluence-base-url`), HighValue: true},
	{Name: "Atlassian Jira", Category: "panel", Headers: h("x-arequestid", `.`), Body: re(`jira\.webresources|ajs-jira-base-url`), HighValue: true},
	{Name: "SonarQube", Category: "panel", Body: re(`<title>SonarQube</title>`), HighValue: true},
	{Name: "Argo CD", Category: "panel", Body: re(`<title>Argo CD</title>`), HighValue: true},
	{Name: "Jupyter", Category: "panel", Body: re(`<title>(?:Jupyter|Home Page - Select or create a notebook)`), HighValue: true},
	{Name: "Prometheus", Category: "panel", Body: re(`<title>Prometheus Time Series`), HighValue: true},
	{Name: "Portainer", Category: "panel", Body: re(`<title>Portainer</title>`), HighValue: true},
	{Name: "RabbitMQ Management", Category: "panel", Body: re(`<title>RabbitMQ Management</title>`), HighValue: true},
	{Name: "Apache Airflow", Category: "panel", Body: re(`<title>Airflow`), HighValue: true},
	{Name: "Kubernetes Dashboard", Category: "panel", Body: re(`<title>Kubernetes Dashboard</title>`), HighValue: true},
	{Name: "Traefik Dashboard", Category: "panel", Body: re(`<title>Traefik</title>`), HighValue: true},
	{Name: "HashiCorp Consul", Category: "panel", Body: re(`<title>Consul by HashiCorp`), HighValue: true},
	{Name: "Sonatype Nexus", Category: "panel", Headers: h("server", `(?i)nexus/([\d.\-]+)`), HighValue: true},
	{Name: "JFrog Artifactory", Category: "panel", Headers: h("x-artifactory-id", `.`), HighValue: true},
	{Name: "Harbor", Category: "panel", Body: re(`<title>Harbor</title>`), HighValue: true},
	{Name: "Splunk", Category: "panel", Body: re(`Splunk\.util|<title>Splunk`), HighValue: true},
	{Name: "phpMyAdmin", Category: "panel", Body: re(`<title>phpMyAdmin|pma_navigation`), HighValue: true},
	{Name: "Adminer", Category: "panel", Body: re(`<title>Login - Adminer`), HighValue: true},
	{Name: "Outlook Web App", Category: "panel", Headers: h("x-owa-version", `([\d.]+)`), Body: re(`/owa/auth/`), HighValue: true},
	{Name: "Microsoft SharePoint", Category: "panel", Headers: h("microsoftsharepointteamservices", `([\d.]+)`), HighValue: true},
	{Name: "Citrix Gateway", Category: "panel", Cookies: re(`^NSC_`), Body: re(`/vpn/index\.html|Citrix Gateway`), HighValue: true},
	{Name: "Fortinet FortiGate", Category: "panel", Body: re(`/remote/login|fgt_lang`), HighValue: true},
	{Name: "Pulse/Ivanti Connect Secure", Category: "panel", Body: re(`/dana-na/`), HighValue: true},
	{Name: "GlobalProtect", Category: "panel", Body: re(`global-protect/login`), HighValue: true},
	{Name: "Apache Solr", Category: "panel", Body: re(`<title>Solr Admin</title>`), HighValue: true},
	{Name: "Elasticsearch", Category: "panel", Body: re(`"cluster_name"\s*:.*"tagline"\s*:\s*"You Know, for Search"`), HighValue: true},
	{Name: "MinIO Console", Category: "panel", Body: re(`<title>MinIO Console</title>`), HighValue: true},
	{Name: "Laravel Telescope", Category: "panel", Body: re(`<title>Telescope`), HighValue: true},
	{Name: "Werkzeug Debugger", Category: "panel", Body: re(`Werkzeug Debugger|__debugger__`), HighValue: true},
}
