// Package schema is the declarative field registry shared by all clients.
package schema

// FieldType is the logical type of a field.
type FieldType string

const (
	TypeString     FieldType = "string"
	TypeInt        FieldType = "int"
	TypeBool       FieldType = "bool"
	TypeEnum       FieldType = "enum"
	TypeStringList FieldType = "string_list"
	TypeSecret     FieldType = "secret"
)

// FieldSpec describes one field of an entity.
type FieldSpec struct {
	Name        string    `json:"name"`
	JSONKey     string    `json:"jsonKey"`
	Type        FieldType `json:"type"`
	Default     any       `json:"default,omitempty"`
	Min         *int      `json:"min,omitempty"`
	Max         *int      `json:"max,omitempty"`
	EnumValues  []string  `json:"enumValues,omitempty"`
	Required    bool      `json:"required,omitempty"`
	Trim        bool      `json:"trim,omitempty"`
	Secret      bool      `json:"secret,omitempty"`
	MergePolicy string    `json:"mergePolicy,omitempty"` // "lww" | "union" | "local" | "remote"
}

// EntitySchema describes one entity.
type EntitySchema struct {
	Entity  string      `json:"entity"`
	Version int         `json:"version"`
	Fields  []FieldSpec `json:"fields"`
}

func ip(v int) *int { return &v }

func intField(name, key string, def, min, max int) FieldSpec {
	return FieldSpec{Name: name, JSONKey: key, Type: TypeInt, Default: def, Min: ip(min), Max: ip(max), MergePolicy: "lww"}
}

func strField(name, key string, def string, required bool) FieldSpec {
	return FieldSpec{Name: name, JSONKey: key, Type: TypeString, Default: def, Required: required, Trim: true, MergePolicy: "lww"}
}

func boolField(name, key string, def bool) FieldSpec {
	return FieldSpec{Name: name, JSONKey: key, Type: TypeBool, Default: def, MergePolicy: "lww"}
}

func enumField(name, key, def string, vals ...string) FieldSpec {
	return FieldSpec{Name: name, JSONKey: key, Type: TypeEnum, Default: def, EnumValues: vals, Trim: true, MergePolicy: "lww"}
}

func secretField(name, key string) FieldSpec {
	return FieldSpec{Name: name, JSONKey: key, Type: TypeSecret, Secret: true, MergePolicy: "lww"}
}
