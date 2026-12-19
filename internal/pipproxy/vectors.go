// Package pipproxy 提供 pip 中央代理网关入口的协议解析与一致性基础。
// T01 阶段仅包含跨语言测试向量的加载与结构校验；索引入口实现属 T06。
package pipproxy

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

// VectorFile 是与主仓 src/tests/fixtures/pip_proxy/data/vectors.json
// 逐字节一致的跨语言副本在网关仓内的路径。
//
// 副本由主仓导出生成，禁止在网关侧单独编辑；两侧测试以同一副本
// 消费保证解析行为一致。路径相对本包源文件定位。
func VectorFile() (string, error) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		return "", fmt.Errorf("无法定位本包源文件路径")
	}
	return filepath.Join(filepath.Dir(thisFile), "testdata", "vectors.json"), nil
}

// NameNormalizationVector 是名称归一化（PEP 503）测试向量。
type NameNormalizationVector struct {
	Input    string `json:"input"`
	Expected string `json:"expected"`
}

// FileExpectation 是单个项目页文件条目的期望结果。
type FileExpectation struct {
	Filename          string            `json:"filename"`
	URL               string            `json:"url"`
	Hashes            map[string]string `json:"hashes"`
	CoreMetadataHash  string            `json:"core_metadata_hash"`
	MetadataField     string            `json:"metadata_field"`
	RequiresPython    string            `json:"requires_python"`
	Yanked            bool              `json:"yanked"`
	YankedReason      string            `json:"yanked_reason"`
}

// ProjectVector 是单个项目页样本及其期望解析结果。
type ProjectVector struct {
	Name      string            `json:"name"`
	SourceURL string            `json:"source_url"`
	Format    string            `json:"format"`
	Body      string            `json:"body"`
	Files     []FileExpectation `json:"files"`
}

// ErrorSample 是必须拒绝解析的错误页样本。
type ErrorSample struct {
	Name                  string `json:"name"`
	HTTPStatus            int    `json:"http_status"`
	ContentType           string `json:"content_type"`
	Body                  string `json:"body"`
	ExpectParsedAsProject bool   `json:"expect_parsed_as_project"`
}

// Vectors 是跨语言向量副本的完整结构。
type Vectors struct {
	NameNormalization []NameNormalizationVector `json:"name_normalization"`
	Projects           []ProjectVector           `json:"projects"`
	RootPageProjects   []string                  `json:"root_page_projects"`
	ErrorSamples       []ErrorSample             `json:"error_samples"`
}

// LoadVectors 读取并解析向量副本。
func LoadVectors() (*Vectors, error) {
	path, err := VectorFile()
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读取向量副本失败 %s: %w", path, err)
	}
	var vectors Vectors
	if err := json.Unmarshal(raw, &vectors); nil != err {
		return nil, fmt.Errorf("解析向量副本失败 %s: %w", path, err)
	}
	return &vectors, nil
}
