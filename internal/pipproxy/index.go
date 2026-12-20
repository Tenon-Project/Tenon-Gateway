// 索引页渲染：根页与项目页的 HTML / JSON 协商输出（T06 附录契约）。
//
// 依据 Accept 权重选择 application/vnd.pypi.simple.v1+json、
// application/vnd.pypi.simple.v1+html 或 text/html；通配默认 HTML；
// 均不接受返回 406。设置 Vary: Accept；名称转小写并按 PEP 503 归一。
package pipproxy

import (
	"fmt"
	"net/http"
	"sort"
	"strings"

	"html/template"
)

// NegotiatedFormat 是 Accept 协商出的输出格式。
type NegotiatedFormat int

const (
	// FormatJSON 输出 Simple JSON v1。
	FormatJSON NegotiatedFormat = iota
	// FormatHTML 输出 Simple HTML v1。
	FormatHTML
)

// JSONContentType / HTMLContentType 是对外声明的内容类型（固定 v1）。
const (
	JSONContentType = "application/vnd.pypi.simple.v1+json"
	HTMLContentType = "application/vnd.pypi.simple.v1+html"
)

// negotiate 按 Accept 头选择输出格式；均不接受或缺失时默认 HTML。
func negotiate(accept string) (NegotiatedFormat, bool) {
	if strings.TrimSpace(accept) == "" {
		return FormatHTML, true
	}
	jsonWeight := acceptWeight(accept, "application/vnd.pypi.simple.v1+json")
	htmlWeight := acceptWeight(accept, "application/vnd.pypi.simple.v1+html")
	textHTMLWeight := acceptWeight(accept, "text/html")
	wildcard := strings.Contains(accept, "*/*")
	switch {
	case jsonWeight > 0 && jsonWeight >= htmlWeight && jsonWeight >= textHTMLWeight:
		return FormatJSON, true
	case htmlWeight > 0 || textHTMLWeight > 0:
		return FormatHTML, true
	case wildcard:
		return FormatHTML, true // 通配默认 HTML
	default:
		return FormatHTML, false // 均不接受 → 406
	}
}

// acceptWeight 提取指定媒体类型在 Accept 中的 q 权重（未列即 0）。
func acceptWeight(accept, media string) float64 {
	best := 0.0
	for _, part := range strings.Split(accept, ",") {
		entry := strings.TrimSpace(part)
		if entry == "" {
			continue
		}
		mediaAndParams := strings.SplitN(entry, ";", 2)
		mediaType := strings.TrimSpace(mediaAndParams[0])
		if !strings.EqualFold(mediaType, media) {
			continue
		}
		weight := 1.0
		for _, param := range mediaAndParams[1:] {
			kv := strings.SplitN(strings.TrimSpace(param), "=", 2)
			if len(kv) == 2 && strings.EqualFold(strings.TrimSpace(kv[0]), "q") {
				var q float64
				if _, err := fmt.Sscanf(strings.TrimSpace(kv[1]), "%f", &q); err == nil {
					weight = q
				}
			}
		}
		if weight > best {
			best = weight
		}
	}
	return best
}

// writeNotAcceptable 输出 406（均不接受）。
func writeNotAcceptable(w http.ResponseWriter) {
	w.Header().Set("Vary", "Accept")
	http.Error(w, "not acceptable", http.StatusNotAcceptable)
}

// writeRootPage 输出根页：每项目一个锚点，文本为规范名。
func (s *Server) writeRootPage(w http.ResponseWriter, r *http.Request, projects []string) {
	format, ok := negotiate(r.Header.Get("Accept"))
	if !ok {
		writeNotAcceptable(w)
		return
	}
	sorted := append([]string(nil), projects...)
	sort.Strings(sorted)
	base := s.cfg.BasePath
	switch format {
	case FormatJSON:
		w.Header().Set("Content-Type", JSONContentType)
		w.Header().Set("Vary", "Accept")
		type rootJSON struct {
			Meta     struct {
				APIVersion string `json:"api-version"`
			} `json:"meta"`
			Projects []struct {
				Name string `json:"name"`
			} `json:"projects"`
		}
		var payload rootJSON
		payload.Meta.APIVersion = "1.0"
		for _, name := range sorted {
			payload.Projects = append(payload.Projects, struct {
				Name string `json:"name"`
			}{Name: name})
		}
		writeJSON(w, http.StatusOK, payload)
	default:
		w.Header().Set("Content-Type", HTMLContentType)
		w.Header().Set("Vary", "Accept")
		var b strings.Builder
		b.WriteString("<!DOCTYPE html>\n<html><body>\n")
		for _, name := range sorted {
			link := template.HTMLEscapeString(base + "/simple/" + name + "/")
			text := template.HTMLEscapeString(name)
			fmt.Fprintf(&b, "<a href=\"%s\">%s</a><br/>\n", link, text)
		}
		b.WriteString("</body></html>\n")
		_, _ = w.Write([]byte(b.String()))
	}
}

// ProjectFileEntry 是项目页候选（由 PolicyProvider/内部索引接口填充）。
type ProjectFileEntry struct {
	Filename        string
	Hashes          map[string]string
	RequiresPython  string
	Yanked          bool
	YankedReason    string
	CoreMetadata    string // PEP 658/714 声明（sha256=<hex> 或空）
	MetadataField   string // data-core-metadata / core-metadata
}

// writeProjectPage 输出项目页：每文件一个锚点，文本为原文件名。
func (s *Server) writeProjectPage(w http.ResponseWriter, r *http.Request, projectName string, files []ProjectFileEntry) {
	format, ok := negotiate(r.Header.Get("Accept"))
	if !ok {
		writeNotAcceptable(w)
		return
	}
	switch format {
	case FormatJSON:
		type fileJSON struct {
			Filename       string            `json:"filename"`
			URL            string            `json:"url"`
			Hashes         map[string]string `json:"hashes"`
			RequiresPython string            `json:"requires-python,omitempty"`
			Yanked         interface{}        `json:"yanked,omitempty"`
		}
		type projectJSON struct {
			Meta  struct {
				APIVersion string `json:"api-version"`
			} `json:"meta"`
			Name  string     `json:"name"`
			Files []fileJSON `json:"files"`
		}
		var payload projectJSON
		payload.Meta.APIVersion = "1.0"
		payload.Name = projectName
		for _, f := range files {
			entry := fileJSON{
				Filename:       f.Filename,
				URL:            s.fileRefURL(f.Filename, projectName),
				Hashes:         f.Hashes,
				RequiresPython: f.RequiresPython,
			}
			if f.Yanked {
				if f.YankedReason != "" {
					entry.Yanked = map[string]string{"reason": f.YankedReason}
				} else {
					entry.Yanked = true
				}
			}
			payload.Files = append(payload.Files, entry)
		}
		w.Header().Set("Content-Type", JSONContentType)
		w.Header().Set("Vary", "Accept")
		writeJSON(w, http.StatusOK, payload)
	default:
		w.Header().Set("Content-Type", HTMLContentType)
		w.Header().Set("Vary", "Accept")
		var b strings.Builder
		b.WriteString("<!DOCTYPE html>\n<html><body>\n")
		for _, f := range files {
			link := template.HTMLEscapeString(s.fileRefURL(f.Filename, projectName))
			text := template.HTMLEscapeString(f.Filename)
			b.WriteString(fmt.Sprintf("<a href=\"%s\">%s</a><br/>\n", link, text))
		}
		b.WriteString("</body></html>\n")
		_, _ = w.Write([]byte(b.String()))
	}
}

// writeJSON 输出 JSON 载荷（内部统一出口）。
func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.WriteHeader(status)
	_ = jsonMarshal(w, payload)
}
