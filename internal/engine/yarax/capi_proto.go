//go:build yrx_fork

package yarax

import (
	"context"
	"fmt"
	"io"
	"staticbench/internal/engine/yarax/modschema"
	"strconv"
	"strings"
	"sync"

	"github.com/bufbuild/protocompile"
	"github.com/bufbuild/protocompile/linker"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/dynamicpb"
)

// protos are the module .proto files vendored from yara-x v1.25.0, kept
// with the module schema (modschema.Protos).
var protos = modschema.Protos

var (
	descOnce  sync.Once
	descFiles linker.Files
	descErr   error
)

// descriptors compiles the vendored protos once.
func descriptors() (linker.Files, error) {
	descOnce.Do(func() {
		c := protocompile.Compiler{
			Resolver: protocompile.WithStandardImports(&protocompile.SourceResolver{
				Accessor: func(path string) (io.ReadCloser, error) { return protos.Open("protos/" + path) },
			}),
		}
		names := make([]string, len(FeatureModules))
		for i, m := range FeatureModules {
			names[i] = m + ".proto"
		}
		descFiles, descErr = c.Compile(context.Background(), names...)
		if descErr != nil {
			descErr = fmt.Errorf("yarax: compiling module protos: %w", descErr)
		}
	})
	return descFiles, descErr
}

func decodeProto(message string, data []byte) (Tree, error) {
	files, err := descriptors()
	if err != nil {
		return nil, err
	}
	d, err := files.AsResolver().FindDescriptorByName(protoreflect.FullName(message))
	if err != nil {
		return nil, fmt.Errorf("message %s: %w", message, err)
	}
	md, ok := d.(protoreflect.MessageDescriptor)
	if !ok {
		return nil, fmt.Errorf("%s is not a message", message)
	}
	m := dynamicpb.NewMessage(md)
	if err := (proto.UnmarshalOptions{AllowPartial: true}).Unmarshal(data, m); err != nil {
		return nil, fmt.Errorf("unmarshal %s: %w", message, err)
	}
	return messageTree(m), nil
}

func messageTree(m protoreflect.Message) Tree {
	t := Tree{}
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		name := string(fd.Name())
		switch {
		case fd.IsList():
			l := v.List()
			out := make([]any, l.Len())
			for i := range out {
				out[i] = scalar(fd, l.Get(i))
			}
			t[name] = out
		case fd.IsMap():
			mt := Tree{}
			vd := fd.MapValue()
			v.Map().Range(func(k protoreflect.MapKey, mv protoreflect.Value) bool {
				mt[k.String()] = scalar(vd, mv)
				return true
			})
			t[name] = mt
		default:
			t[name] = scalar(fd, v)
		}
		return true
	})
	return t
}

// scalar maps one value onto the Tree types, matching yr dump's JSON: enums
// by name, unsigned 64-bit values wrapped to int64, integral floats as int64.
func scalar(fd protoreflect.FieldDescriptor, v protoreflect.Value) any {
	switch fd.Kind() {
	case protoreflect.BoolKind:
		return v.Bool()
	case protoreflect.EnumKind:
		if ev := fd.Enum().Values().ByNumber(v.Enum()); ev != nil {
			return string(ev.Name())
		}
		return int64(v.Enum())
	case protoreflect.Int32Kind, protoreflect.Sint32Kind, protoreflect.Sfixed32Kind,
		protoreflect.Int64Kind, protoreflect.Sint64Kind, protoreflect.Sfixed64Kind:
		return v.Int()
	case protoreflect.Uint32Kind, protoreflect.Fixed32Kind,
		protoreflect.Uint64Kind, protoreflect.Fixed64Kind:
		return int64(v.Uint()) //nolint:gosec // yr dump wraps u64 the same way
	case protoreflect.FloatKind:
		f, _ := strconv.ParseFloat(strconv.FormatFloat(v.Float(), 'g', -1, 32), 64)
		return integralToInt(f)
	case protoreflect.DoubleKind:
		return integralToInt(v.Float())
	case protoreflect.StringKind:
		return strings.Clone(v.String())
	case protoreflect.BytesKind:
		return append([]byte{}, v.Bytes()...) // non-nil, like the decoded base64
	case protoreflect.MessageKind, protoreflect.GroupKind:
		return messageTree(v.Message())
	}
	return nil
}
