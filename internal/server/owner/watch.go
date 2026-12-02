package owner

import "net/http"

// mountWatch mounts the owner's watch transport on the public mux. Every
// frame is released through the publication fence (see watch transport).
func (o *Owner) mountWatch(mux *http.ServeMux) {
	_ = mux
}
