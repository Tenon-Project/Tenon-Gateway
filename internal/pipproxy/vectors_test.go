package pipproxy

import (
	"strings"
	"testing"
)

// TestVectorCopyComplete 校验向量副本结构完整：样本齐全、错误样本
// 全部要求拒绝解析、%2B 编码保留、相对链接按 source_url 解析。
// 与主仓 src/tests/unit/test_pip_proxy_vectors.py 的断言保持同口径。
func TestVectorCopyComplete(t *testing.T) {
	vectors, err := LoadVectors()
	if err != nil {
		t.Fatalf("加载向量副本失败: %v", err)
	}

	if len(vectors.NameNormalization) == 0 {
		t.Fatal("名称归一化向量为空")
	}
	for _, nv := range vectors.NameNormalization {
		if nv.Input == "" || nv.Expected == "" {
			t.Fatalf("名称归一化向量字段为空: %+v", nv)
		}
	}
	if nv, _ := findNormalization(vectors, "Foo_Bar.baz"); nv == nil || nv.Expected != "foo-bar-baz" {
		t.Fatalf("Foo_Bar.baz 归一化期望缺失或错误: %+v", nv)
	}

	if len(vectors.Projects) != 3 {
		t.Fatalf("项目样本数量期望 3, 实际 %d", len(vectors.Projects))
	}
	for _, project := range vectors.Projects {
		if len(project.Files) == 0 {
			t.Fatalf("项目 %s 无文件条目", project.Name)
		}
		for _, file := range project.Files {
			if file.Filename == "" || file.URL == "" {
				t.Fatalf("项目 %s 文件条目缺少文件名或 URL", project.Name)
			}
			digest, ok := file.Hashes["sha256"]
			if !ok || len(digest) != 64 {
				t.Fatalf("项目 %s 文件 %s sha256 摘要缺失或长度非 64: %q",
					project.Name, file.Filename, digest)
			}
			if file.CoreMetadataHash != "" && file.MetadataField == "" {
				t.Fatalf("项目 %s 文件 %s 有元数据摘要但缺声明字段名", project.Name, file.Filename)
			}
		}
	}

	// %2B 编码保留：demo-pkg 含 CUDA 本地版本文件名
	demoPkg, ok := findProject(vectors, "demo-pkg")
	if !ok {
		t.Fatal("缺少 demo-pkg 样本")
	}
	cudaKept := false
	for _, file := range demoPkg.Files {
		if strings.Contains(file.Filename, "%2B") && strings.Contains(file.URL, "%2B") {
			cudaKept = true
		}
	}
	if !cudaKept {
		t.Fatal("demo-pkg 样本未覆盖 %2B 编码保留")
	}

	// 相对链接解析：demo-sparse 的 ../files/ 依据 source_url 归一
	demoSparse, ok := findProject(vectors, "demo-sparse")
	if !ok {
		t.Fatal("缺少 demo-sparse 样本")
	}
	// ../files/af04 相对 .../simple/demo-sparse/ 按 RFC 3986 上一层
	if !strings.HasSuffix(demoSparse.Files[0].URL, "/simple/files/af04/demo_sparse-0.0.1.tar.gz") {
		t.Fatalf("demo-sparse 相对链接解析结果异常: %s", demoSparse.Files[0].URL)
	}

	if len(vectors.RootPageProjects) == 0 {
		t.Fatal("根页项目列表为空")
	}

	for _, sample := range vectors.ErrorSamples {
		if sample.ExpectParsedAsProject {
			t.Fatalf("错误样本 %s 不允许期望可解析", sample.Name)
		}
	}
}

func findNormalization(vectors *Vectors, input string) (*NameNormalizationVector, bool) {
	for i := range vectors.NameNormalization {
		if vectors.NameNormalization[i].Input == input {
			return &vectors.NameNormalization[i], true
		}
	}
	return nil, false
}

func findProject(vectors *Vectors, name string) (*ProjectVector, bool) {
	for i := range vectors.Projects {
		if vectors.Projects[i].Name == name {
			return &vectors.Projects[i], true
		}
	}
	return nil, false
}
