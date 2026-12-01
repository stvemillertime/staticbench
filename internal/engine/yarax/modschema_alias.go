// The module schema is the leaf modschema's (ADR 0003): the names below
// keep yarax's callers as they were. Their declarations and
// documentation are in modschema.
package yarax

import "staticbench/internal/engine/yarax/modschema"

type (
	Enum      = modschema.Enum
	Field     = modschema.Field
	FieldType = modschema.FieldType
	Module    = modschema.Module
	Schema    = modschema.Schema
)

const (
	TypeBool    = modschema.TypeBool
	TypeBytes   = modschema.TypeBytes
	TypeEnum    = modschema.TypeEnum
	TypeFloat   = modschema.TypeFloat
	TypeInt     = modschema.TypeInt
	TypeMap     = modschema.TypeMap
	TypeMessage = modschema.TypeMessage
	TypeString  = modschema.TypeString
)

var (
	ModuleSchema = modschema.ModuleSchema
)
