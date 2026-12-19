package io.mesh.android.vpn
import org.junit.Test
class CompactTest {
 @Test fun probe() {
 val default=setOf(Route("0.0.0.0",0))
 val p=VpnRoutePlan(default,(0 until 6000).map { Route("30.${it/256}.${it%256}.0",24) }.toSet()).compact()
 println(p); check(p.addRoutes.size+p.excludeRoutes.size <= 8)
 val q=VpnRoutePlan(default,(1..255).map { Route("31.0.0.$it",32) }.toSet()).compact()
 check(q.excludeRoutes==setOf(Route("31.0.0.0",24)) && q.addRoutes==default+Route("31.0.0.0",32))
 }
}
