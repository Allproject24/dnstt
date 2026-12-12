package slowdns

type SocketProtector interface {
	Protect(fd int32) bool
}

type DestinationObserver interface {
	CanReportDestination() bool
	OnDestination(addr string)
}
