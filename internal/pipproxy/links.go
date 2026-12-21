// 受控文件引用与请求分发（T06）。
//
// 项目页下载地址统一改写为 /pip/files/{opaque_id}/{filename}，逐次校验
// 授权；opaque_id 是服务端签发的不透明标识，禁止以任意 URL 作为代理
// 参数。名称转小写并按 PEP 503 归一；规范路径带尾斜杠；未知项目 404。
package pipproxy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
)

// ErrUnauthorized 表示会话未授权或已撤销。
var ErrUnauthorized = errors.New("pip session unauthorized")

// ErrForbidden 表示会话有效但无权访问该资源。
var ErrForbidden = errors.New("pip session forbidden")

// ErrNotFound 表示项目或文件不存在（可见性不泄露）。
var ErrNotFound = errors.New("pip resource not found")

// ErrUnavailable 表示上游策略视图或缓存未就绪（Panel 桥不可达、缓存
// 未命中且无回源地址等）；网关按 503 拒绝，不降级放行。
var ErrUnavailable = errors.New("pip upstream view unavailable")

// isValidCanonicalName 校验归一名只含小写字母、数字与连字符。
//
// 归一后仍含路径元字符（/ ? # : 等）的输入一律 404，重定向 Location
// 只可能是站内规范路径，杜绝归一重定向被构造成开放跳转。
func isValidCanonicalName(canonical string) bool {
	if canonical == "" {
		return false
	}
	for _, r := range canonical {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= '0' && r <= '9':
		case r == '-':
		default:
			return false
		}
	}
	return true
}

// normalizeName PEP 503：小写、连续 [-._] 归一为单个连字符。
func normalizeName(name string) string {
	name = strings.ToLower(name)
	var b strings.Builder
	prevSep := false
	for _, r := range name {
		if r == '-' || r == '_' || r == '.' {
			if !prevSep {
				b.WriteRune('-')
			}
			prevSep = true
			continue
		}
		prevSep = false
		b.WriteRune(r)
	}
	return b.String()
}

// fileOpaqueID 生成项目内文件的稳定不透明引用（不含可读语义）。
func fileOpaqueID(project, filename string) string {
	digest := sha256.Sum256([]byte(project + "\x00" + filename))
	return hex.EncodeToString(digest[:16])
}

// fileRefURL 构造受控文件引用地址。
func (s *Server) fileRefURL(filename, project string) string {
	return s.cfg.BasePath + "/files/" + fileOpaqueID(project, filename) + "/" + filename
}

// handleSimpleRoot 处理根页与项目页分发（前缀 /simple/，外层已 guard）。
func (s *Server) handleSimpleRoot(w http.ResponseWriter, r *http.Request) {
	auth := r.Header.Get("Authorization")
	policy, err := s.cfg.Provider.AuthorizeSession(r.Context(), auth)
	if err != nil {
		writeAuthError(w, err)
		return
	}
	// 无尾斜杠的根路径规范化重定向
	rest := strings.TrimPrefix(r.URL.Path, s.cfg.BasePath+"/simple/")
	if rest == "" {
		if !strings.HasSuffix(r.URL.Path, "/") {
			http.Redirect(w, r, s.cfg.BasePath+"/simple/", http.StatusMovedPermanently)
			return
		}
		s.writeRootPage(w, r, policy.ProjectList)
		return
	}
	// 项目页：名称归一 + 规范尾斜杠重定向
	rest = strings.TrimSuffix(rest, "/")
	canonical := normalizeName(rest)
	if !isValidCanonicalName(canonical) {
		// 归一后仍含路径元字符的输入直接 404（不依赖上游路径清理）
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if canonical != rest || !strings.HasSuffix(r.URL.Path, "/") {
		http.Redirect(w, r, s.cfg.BasePath+"/simple/"+canonical+"/", http.StatusMovedPermanently)
		return
	}
	if !s.projectVisible(policy, canonical) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	files, err := s.projectFiles(r.Context(), auth, canonical)
	if err != nil {
		writeAuthError(w, err)
		return
	}
	s.writeProjectPage(w, r, canonical, files)
}

// handleFile 已由 files.go 的 handleFileDownload 取代（T08 决策链）。
//
// Register 把 /files/ 前缀路由到 handleFileDownload：
//   - 引用表（Provider.ResolveFile）校验文件名绑定；
//   - Resolver 给出取件决策（缓存跳转 / 网关转发）；
//   - 逐次鉴权，签名查询串不落日志。

// projectVisible 判断项目在会话授权集合内。
//
// GroupScoped 会话（未限定单项目）对组内任意规范名放行：项目页的
// 真实候选仍由 Panel 桥按上游事实返回，冷缓存首访不因快照未产生被拒。
func (s *Server) projectVisible(policy *SessionPolicy, canonical string) bool {
	if policy.GroupScoped {
		return true
	}
	for _, name := range policy.ProjectList {
		if name == canonical {
			return true
		}
	}
	return false
}

// projectFiles 取项目候选文件；实现经 Provider 扩展接口（可选）。
func (s *Server) projectFiles(ctx context.Context, auth, canonical string) ([]ProjectFileEntry, error) {
	if fp, ok := s.cfg.Provider.(ProjectFilesProvider); ok {
		return fp.ProjectFiles(ctx, auth, canonical)
	}
	return nil, nil
}

// ProjectFilesProvider 是可选扩展：提供授权项目的候选文件视图。
type ProjectFilesProvider interface {
	ProjectFiles(ctx context.Context, authorization, canonical string) ([]ProjectFileEntry, error)
}

// writeAuthError 把策略层错误映射为稳定 HTTP 状态。
func writeAuthError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrUnauthorized):
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	case errors.Is(err, ErrForbidden):
		http.Error(w, "forbidden", http.StatusForbidden)
	case errors.Is(err, ErrNotFound):
		http.Error(w, "not found", http.StatusNotFound)
	default:
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}
}

// jsonMarshal 是 writeJSON 的编码实现。
func jsonMarshal(w http.ResponseWriter, payload any) error {
	encoder := json.NewEncoder(w)
	return encoder.Encode(payload)
}
