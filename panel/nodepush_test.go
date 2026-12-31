package panel

import (
	"strings"
	"testing"

	"github.com/spf13/viper"
)

func TestNodePushYAML(t *testing.T) {
	v := viper.New()
	v.SetConfigType("yaml")
	if err := v.ReadConfig(strings.NewReader(`
Nodes:
  - PanelType: SSpanel
    ApiConfig:
      NodeID: 1
      EnableNodePush: true
  - PanelType: SSpanel
    ApiConfig:
      NodeID: 2
`)); err != nil {
		t.Fatal(err)
	}
	var p Config
	if err := v.Unmarshal(&p); err != nil {
		t.Fatal(err)
	}
	if len(p.NodesConfig) != 2 || !p.NodesConfig[0].ApiConfig.EnableNodePush || p.NodesConfig[1].ApiConfig.EnableNodePush {
		t.Fatal("EnableNodePush must be opt-in per node")
	}
}
