package pdprest

import (
	"encoding/xml"
	"io"
	"net/http"
	"strings"
)

const wadlNamespace = "http://wadl.dev.java.net/2009/02"
const jerseyNamespace = "http://jersey.java.net/"

type wadlApplication struct {
	XMLName   xml.Name      `xml:"http://wadl.dev.java.net/2009/02 application"`
	Grammars  struct{}      `xml:"grammars"`
	Resources wadlResources `xml:"resources"`
}
type wadlResources struct {
	Base      string         `xml:"base,attr"`
	Resources []wadlResource `xml:"resource"`
}
type wadlResource struct {
	Path      string         `xml:"path,attr"`
	Params    []wadlParam    `xml:"param"`
	Methods   []wadlMethod   `xml:"method"`
	Resources []wadlResource `xml:"resource"`
	Extended  *bool          `xml:"http://jersey.java.net/ extended,omitempty"`
}
type wadlParam struct {
	XMLNS string `xml:"xmlns:xs,attr"`
	Name  string `xml:"name,attr"`
	Style string `xml:"style,attr"`
	Type  string `xml:"type,attr"`
}
type wadlMethod struct {
	ID       string      `xml:"id,attr"`
	Name     string      `xml:"name,attr"`
	Request  *wadlEntity `xml:"request,omitempty"`
	Response wadlEntity  `xml:"response"`
	Extended *bool       `xml:"http://jersey.java.net/ extended,omitempty"`
}
type wadlEntity struct {
	Representations []wadlRepresentation `xml:"representation"`
}
type wadlRepresentation struct {
	MediaType string `xml:"mediaType,attr"`
}

func wadlEntityFor(media ...string) wadlEntity {
	entity := wadlEntity{}
	for _, value := range media {
		entity.Representations = append(entity.Representations, wadlRepresentation{value})
	}
	return entity
}
func wadlPOST(path, id string, detailed bool) wadlResource {
	request := wadlEntityFor("application/json")
	resource := wadlResource{Path: path, Methods: []wadlMethod{{ID: id, Name: "POST", Request: &request, Response: wadlEntityFor("application/json")}}}
	if detailed {
		resource.Methods = append(resource.Methods, wadlOPTIONS("application/vnd.sun.wadl+xml", "text/plain", "*/*")...)
	}
	return resource
}
func wadlOPTIONS(media ...string) []wadlMethod {
	var methods []wadlMethod
	for _, value := range media {
		extended := true
		request := wadlEntityFor("*/*")
		methods = append(methods, wadlMethod{ID: "apply", Name: "OPTIONS", Request: &request, Response: wadlEntityFor(value), Extended: &extended})
	}
	return methods
}

// WADL describes the registered resource and framework-generated OPTIONS. The
// Jersey version/provenance doc elements are deliberately not impersonated.
func wadlDocument(request *http.Request, path string, detailed bool) string {
	scheme := "http"
	if request.TLS != nil {
		scheme = "https"
	}
	host := request.Host
	if scheme == "http" {
		host = strings.TrimSuffix(host, ":80")
	} else {
		host = strings.TrimSuffix(host, ":443")
	}
	application := wadlApplication{Resources: wadlResources{Base: scheme + "://" + host + "/authz/"}}
	if path != "/authz/application.wadl" {
		id := "authorize"
		if strings.HasSuffix(path, "/authorizeMulti") {
			id = "authorizeMulti"
		}
		if strings.HasSuffix(path, "/permissions") {
			id = "getResourcePermissions"
		}
		application.Resources.Resources = []wadlResource{wadlPOST(strings.TrimPrefix(request.URL.EscapedPath(), "/authz/"), id, false)}
	} else {
		application.Resources.Resources = []wadlResource{{Path: "/v1", Resources: []wadlResource{
			wadlPOST("/authorizeMulti", "authorizeMulti", detailed),
			wadlPOST("/permissions", "getResourcePermissions", detailed),
			wadlPOST("/authorize", "authorize", detailed),
		}}}
		if detailed {
			extended := true
			grammar := wadlResource{Path: "{path}", Params: []wadlParam{{XMLNS: "http://www.w3.org/2001/XMLSchema", Name: "path", Style: "template", Type: "xs:string"}},
				Methods: []wadlMethod{{ID: "getExternalGrammar", Name: "GET", Response: wadlEntityFor("application/xml"), Extended: &extended}}, Extended: &extended}
			grammar.Methods = append(grammar.Methods, wadlOPTIONS("text/plain", "*/*")...)
			wadl := wadlResource{Path: "application.wadl", Methods: []wadlMethod{{ID: "getWadl", Name: "GET", Response: wadlEntityFor("application/vnd.sun.wadl+xml", "application/xml"), Extended: &extended}}, Resources: []wadlResource{grammar}, Extended: &extended}
			wadl.Methods = append(wadl.Methods, wadlOPTIONS("text/plain", "*/*")...)
			application.Resources.Resources = append(application.Resources.Resources, wadl)
		}
	}
	data, err := xml.Marshal(application)
	if err != nil {
		// All element/attribute names above are fixed, and encoding/xml escapes
		// host values; there is no fallible user-supplied XML schema here.
		panic(err)
	}
	return xml.Header + string(data)
}

func serveWADL(w http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodGet && request.Method != http.MethodHead {
		allow := "GET,OPTIONS"
		if request.Method == http.MethodTrace {
			allow = "OPTIONS"
		}
		w.Header().Set("Allow", allow)
		transportFailure(w, request, http.StatusMethodNotAllowed)
		return
	}
	ranges, status := acceptRanges(request)
	if status != 0 {
		transportFailure(w, request, status)
		return
	}
	for _, media := range ranges {
		for _, subtype := range []string{"vnd.sun.wadl+xml", "xml"} {
			if media.matches("application", subtype) {
				w.Header().Set("Content-Type", formatMedia("application", subtype, media.params, false))
				w.WriteHeader(http.StatusOK)
				if request.Method != http.MethodHead {
					detailed := strings.EqualFold(request.URL.Query().Get("detail"), "true")
					_, _ = io.WriteString(w, wadlDocument(request, "/authz/application.wadl", detailed))
				}
				return
			}
		}
	}
	transportFailure(w, request, http.StatusNotAcceptable)
}
