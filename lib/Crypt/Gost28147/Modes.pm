package Crypt::Gost28147::Modes;
use strict;
use warnings;
use Crypt::Gost28147::SBoxes qw/get/;
use Crypt::Gost28147::BlockCipher ();

sub _pad_pkcs7 {
  my ($data, $bs) = @_;
  my $pad = $bs - (length($data) % $bs);
  $pad = $bs if $pad == 0;
  return $data . chr($pad) x $pad;
}

sub _unpad_pkcs7 {
  my ($data) = @_;
  return $data if length($data) == 0;
  my $pad = ord(substr($data, -1));
  return $data if $pad < 1 || $pad > 8 || $pad > length($data);
  my $tail = substr($data, -$pad);
  return $data if $tail ne (chr($pad) x $pad);
  return substr($data, 0, length($data) - $pad);
}

sub encrypt {
  my ($class, $pt, $opts) = @_;
  my $mode = lc($opts->{mode} || 'ecb');
  my $iv   = $opts->{iv};
  my $sbox_name = $opts->{sbox} || 'default';
  my $sbox = get($sbox_name);
  my $ks = Crypt::Gost28147::BlockCipher->make_key_schedule($opts->{key});

  my $ct = '';
  if ($mode eq 'ecb') {
    my $data = _pad_pkcs7($pt, 8);
    for my $blk (unpack('(a8)*', $data)) {
      my ($l,$r) = unpack('VV',$blk);
      ($l,$r) = Crypt::Gost28147::BlockCipher->encrypt_block($l,$r,$ks,$sbox_name);
      $ct .= pack('VV',$l,$r);
    }
  } elsif ($mode eq 'cbc') {
    die 'IV required for CBC' unless defined $iv && length($iv)==8;
    my $prev = $iv;
    my $data = _pad_pkcs7($pt, 8);
    for my $blk (unpack('(a8)*', $data)) {
      my ($l,$r) = unpack('VV',$blk);
      $l ^= unpack('V', substr($prev,0,4));
      $r ^= unpack('V', substr($prev,4,4));
      ($l,$r) = Crypt::Gost28147::BlockCipher->encrypt_block($l,$r,$ks,$sbox_name);
      my $out = pack('VV',$l,$r);
      $ct .= $out; $prev = $out;
    }
  } elsif ($mode eq 'cfb') {
    die 'IV required for CFB' unless defined $iv && length($iv)==8;
    my $prev = $iv;
    for my $blk (unpack('(a8)*', $pt)) {
      my ($el,$er) = Crypt::Gost28147::BlockCipher->encrypt_block(unpack('VV',$prev),$ks,$sbox_name);
      my $gamma = pack('VV',$el,$er);
      my $out = $blk ^ $gamma;
      $ct .= $out; $prev = $out;
    }
  } elsif ($mode eq 'ofb') {
    die 'IV required for OFB' unless defined $iv && length($iv)==8;
    my $gamma = $iv;
    for my $blk (unpack('(a8)*', $pt)) {
      my ($el,$er) = Crypt::Gost28147::BlockCipher->encrypt_block(unpack('VV',$gamma),$ks,$sbox_name);
      $gamma = pack('VV',$el,$er);
      $ct .= $blk ^ $gamma;
    }
  } elsif ($mode eq 'ctr') {
    die 'IV (counter) required for CTR' unless defined $iv && length($iv)==8;
    my $ctr = $iv;
    for my $blk (unpack('(a8)*', $pt)) {
      my ($el,$er) = Crypt::Gost28147::BlockCipher->encrypt_block(unpack('VV',$ctr),$ks,$sbox_name);
      my $gamma = pack('VV',$el,$er);
      $ct .= $blk ^ $gamma;
      my $hi = unpack('V', substr($ctr,0,4));
      my $lo = unpack('V', substr($ctr,4,4));
      $lo = ($lo + 1) & 0xFFFFFFFF;
      $ctr = pack('VV',$hi,$lo);
    }
  } elsif ($mode eq 'gamma') {
    die 'IV required for gamma' unless defined $iv && length($iv)==8;
    my $s1 = substr($iv,0,4);
    my $s2 = substr($iv,4,4);
    for my $blk (unpack('(a8)*', $pt)) {
      my ($el,$er) = Crypt::Gost28147::BlockCipher->encrypt_block(unpack('VV',$s1.$s2),$ks,$sbox_name);
      my $gamma = pack('VV',$el,$er);
      $ct .= $blk ^ $gamma;
      my $v1 = (unpack('V',$s1) + 0x01010101) & 0xFFFFFFFF;
      my $v2 = (unpack('V',$s2) + 0x01010401) & 0xFFFFFFFF;
      $s1 = pack('V',$v1); $s2 = pack('V',$v2);
    }
  } else {
    die "Unknown mode: $mode";
  }
  return $ct;
}

sub decrypt {
  my ($class, $ct, $opts) = @_;
  my $mode = lc($opts->{mode} || 'ecb');
  my $iv   = $opts->{iv};
  my $sbox_name = $opts->{sbox} || 'default';
  my $sbox = get($sbox_name);
  my $ks = Crypt::Gost28147::BlockCipher->make_key_schedule($opts->{key});

  my $pt = '';
  if ($mode eq 'ecb') {
    for my $blk (unpack('(a8)*', $ct)) {
      my ($l,$r) = unpack('VV',$blk);
      ($l,$r) = Crypt::Gost28147::BlockCipher->decrypt_block($l,$r,$ks,$sbox_name);
      $pt .= pack('VV',$l,$r);
    }
    $pt = _unpad_pkcs7($pt);
  } elsif ($mode eq 'cbc') {
    die 'IV required for CBC' unless defined $iv && length($iv)==8;
    my $prev = $iv;
    for my $blk (unpack('(a8)*', $ct)) {
      my ($l,$r) = unpack('VV',$blk);
      my ($pl,$pr) = Crypt::Gost28147::BlockCipher->decrypt_block($l,$r,$ks,$sbox_name);
      $pl ^= unpack('V', substr($prev,0,4));
      $pr ^= unpack('V', substr($prev,4,4));
      $pt .= pack('VV',$pl,$pr);
      $prev = $blk;
    }
    $pt = _unpad_pkcs7($pt);
  } elsif ($mode eq 'cfb') {
    die 'IV required for CFB' unless defined $iv && length($iv)==8;
    my $prev = $iv;
    for my $blk (unpack('(a8)*', $ct)) {
      my ($el,$er) = Crypt::Gost28147::BlockCipher->encrypt_block(unpack('VV',$prev),$ks,$sbox_name);
      my $gamma = pack('VV',$el,$er);
      my $out = $blk ^ $gamma;
      $pt .= $out; $prev = $blk;
    }
  } elsif ($mode eq 'ofb') {
    die 'IV required for OFB' unless defined $iv && length($iv)==8;
    my $gamma = $iv;
    for my $blk (unpack('(a8)*', $ct)) {
      my ($el,$er) = Crypt::Gost28147::BlockCipher->encrypt_block(unpack('VV',$gamma),$ks,$sbox_name);
      $gamma = pack('VV',$el,$er);
      $pt .= $blk ^ $gamma;
    }
  } elsif ($mode eq 'ctr') {
    die 'IV (counter) required for CTR' unless defined $iv && length($iv)==8;
    my $ctr = $iv;
    for my $blk (unpack('(a8)*', $ct)) {
      my ($el,$er) = Crypt::Gost28147::BlockCipher->encrypt_block(unpack('VV',$ctr),$ks,$sbox_name);
      my $gamma = pack('VV',$el,$er);
      $pt .= $blk ^ $gamma;
      my $hi = unpack('V', substr($ctr,0,4));
      my $lo = unpack('V', substr($ctr,4,4));
      $lo = ($lo + 1) & 0xFFFFFFFF;
      $ctr = pack('VV',$hi,$lo);
    }
  } elsif ($mode eq 'gamma') {
    die 'IV required for gamma' unless defined $iv && length($iv)==8;
    my $s1 = substr($iv,0,4);
    my $s2 = substr($iv,4,4);
    for my $blk (unpack('(a8)*', $ct)) {
      my ($el,$er) = Crypt::Gost28147::BlockCipher->encrypt_block(unpack('VV',$s1.$s2),$ks,$sbox_name);
      my $gamma = pack('VV',$el,$er);
      $pt .= $blk ^ $gamma;
      my $v1 = (unpack('V',$s1) + 0x01010101) & 0xFFFFFFFF;
      my $v2 = (unpack('V',$s2) + 0x01010401) & 0xFFFFFFFF;
      $s1 = pack('V',$v1); $s2 = pack('V',$v2);
    }
  } else {
    die "Unknown mode: $mode";
  }
  return $pt;
}

sub mac {
  my ($class, $data, $opts) = @_;
  my $sbox_name = $opts->{sbox} || 'default';
  my $ks = Crypt::Gost28147::BlockCipher->make_key_schedule($opts->{key});
  my $R = "\0" x 8;
  my $len = length($data);
  my $pad = (8 - ($len % 8)) % 8; # zero padding
  my $padded = $data . ("\0" x $pad);
  for my $blk (unpack('(a8)*', $padded)) {
    my ($rl,$rr) = unpack('NN',$R);
    my ($bl,$br) = unpack('NN',$blk);
    $rl ^= $bl; $rr ^= $br;
    ($rl,$rr) = Crypt::Gost28147::BlockCipher->encrypt_block($rl,$rr,$ks,$sbox_name);
    $R = pack('NN',$rl,$rr);
  }
  return substr($R,4,4);
}

1;


